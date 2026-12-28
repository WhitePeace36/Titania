/*
 * test_h29_wmv_mf_sat_1440.c — Bug Hunt 29 regression tests (dual-arch x86_64 & i386, <= 5 s):
 *   1. H29-CMC-01 #7 (P0) wmvcore.cpp: SyncReader::OpenStream / GetNextSample / SetRange reentrant
 *      Release() inside guest IStream callbacks must not UAF `this` or `core_.lock`.
 *   2. H29-CMC-03 #5 (P1) p4_satellites.cpp: MimeBodyImpl::GetData bad vtable slots (Stat/Seek/Read)
 *      rejected cleanly via tt_probe_com_slots without crashing.
 *   3. H29-CMC-04 #4 & H29-CMC-09 #3 (P1/P2) ieframe_webbrowser.cpp: WebBrowser::Invoke
 *      (document.write DISPID 1054) accepts > 4096 args (4200) and rejects huge overflow cleanly.
 *   4. H29-CMC-09 #2 (P2) mshtml_location.cpp: HtmlWindow::invoke_post_message accepts > 64 args
 *      (80) and rejects 32-bit cArgs*sizeof(VARIANT) overflow cleanly.
 *   5. H29-CMC-04 #3 & H29-CMC-09 #5 (P1/P2) p3_kernel_sat.cpp: SetVirtualDiskMetadata /
 *      GetVirtualDiskMetadata accept > 1 MiB payloads (1 MiB + 4 KiB).
 *   6. H29-CMC-09 #6 (P2) p4_tail_w4.cpp: IMimeHeaderTable AppendRow & SetRowData accept > 65536
 *      byte values (70000 / 72000) and round-trip via GetRowData.
 *   7. H29-CMC-04 #5/#6 (P1) p4_satellites.cpp / p3_nobuiltin_c.cpp: drvSetDefaultCommConfigW > 64 KiB
 *      and SetNPPEtypeSapFilter with guarded vector allocations.
 *   8. H29-CMC-09 #1 (P2) shlwapi_ext.cpp: SHGetAppCompatFlags / MLLoadLibraryW / MLBuildResURLW
 *      with dynamic GetModuleFileNameW path buffers.
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <exdisp.h>
#include <mshtml.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

/* ============================================================================
 * 1. H29-CMC-01 #7: wmvcore.cpp SyncReader self_pin across guest IStream AppCall
 * ============================================================================ */
typedef struct L_IWMSyncReader L_IWMSyncReader;
typedef struct L_IWMSyncReaderVtbl {
    HRESULT (WINAPI *QueryInterface)(L_IWMSyncReader *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(L_IWMSyncReader *);
    ULONG   (WINAPI *Release)(L_IWMSyncReader *);
    HRESULT (WINAPI *Open)(L_IWMSyncReader *, const WCHAR *);
    HRESULT (WINAPI *Close)(L_IWMSyncReader *);
    HRESULT (WINAPI *SetRange)(L_IWMSyncReader *, ULONGLONG, LONGLONG);
    HRESULT (WINAPI *SetRangeByFrame)(L_IWMSyncReader *, WORD, ULONGLONG, LONGLONG);
    HRESULT (WINAPI *GetNextSample)(L_IWMSyncReader *, WORD, IUnknown **, ULONGLONG *, ULONGLONG *, DWORD *, DWORD *, WORD *);
    void *pad[15];
    HRESULT (WINAPI *OpenStream)(L_IWMSyncReader *, IStream *);
} L_IWMSyncReaderVtbl;
struct L_IWMSyncReader { const L_IWMSyncReaderVtbl *lpVtbl; };

typedef struct {
    IStream iface;
    LONG refs;
    const BYTE *data;
    ULONG len;
    ULONG pos;
    IUnknown *reentrant_target;
    LONG arm_mode; /* 0=off, 1=Read, 2=Seek */
    LONG triggered;
    ULONG rel_ret;
} WavStream;

static HRESULT WINAPI ws_qi(IStream *T, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        InterlockedIncrement(&((WavStream *)T)->refs);
        *ppv = T;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ws_addref(IStream *T) { return (ULONG)InterlockedIncrement(&((WavStream *)T)->refs); }
static void ws_maybe_fire(WavStream *s, LONG mode)
{
    LONG cur = InterlockedCompareExchange(&s->arm_mode, 0, 0);
    if ((cur == mode || cur == 3) && InterlockedCompareExchange(&s->arm_mode, 0, cur) == cur && s->reentrant_target) {
        IUnknown *tgt = s->reentrant_target;
        s->reentrant_target = NULL;
        s->rel_ret = IUnknown_Release(tgt);
        InterlockedExchange(&s->triggered, 1);
    }
}
static ULONG WINAPI ws_release(IStream *T)
{
    WavStream *s = (WavStream *)T;
    ws_maybe_fire(s, 4);
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT WINAPI ws_read(IStream *T, void *pv, ULONG cb, ULONG *pcbRead)
{
    WavStream *s = (WavStream *)T;
    ws_maybe_fire(s, 1);
    ULONG avail = (s->pos < s->len) ? (s->len - s->pos) : 0;
    ULONG n = (cb < avail) ? cb : avail;
    if (n && pv) memcpy(pv, s->data + s->pos, n);
    s->pos += n;
    if (pcbRead) *pcbRead = n;
    return (n == cb) ? S_OK : S_FALSE;
}
static HRESULT WINAPI ws_write(IStream *T, const void *pv, ULONG cb, ULONG *pcbW)
{
    (void)T; (void)pv; (void)cb;
    if (pcbW) *pcbW = 0;
    return STG_E_ACCESSDENIED;
}
static HRESULT WINAPI ws_seek(IStream *T, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newpos)
{
    WavStream *s = (WavStream *)T;
    ws_maybe_fire(s, 2);
    LONGLONG base = 0;
    if (origin == STREAM_SEEK_CUR) base = (LONGLONG)s->pos;
    else if (origin == STREAM_SEEK_END) base = (LONGLONG)s->len;
    else if (origin != STREAM_SEEK_SET) return STG_E_INVALIDFUNCTION;
    LONGLONG np = base + move.QuadPart;
    if (np < 0) return STG_E_INVALIDFUNCTION;
    s->pos = (np > (LONGLONG)s->len) ? s->len : (ULONG)np;
    if (newpos) newpos->QuadPart = s->pos;
    return S_OK;
}
static HRESULT WINAPI ws_setsize(IStream *T, ULARGE_INTEGER sz) { (void)T; (void)sz; return E_NOTIMPL; }
static HRESULT WINAPI ws_copyto(IStream *T, IStream *d, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ (void)T; (void)d; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI ws_commit(IStream *T, DWORD f) { (void)T; (void)f; return S_OK; }
static HRESULT WINAPI ws_revert(IStream *T) { (void)T; return E_NOTIMPL; }
static HRESULT WINAPI ws_lock(IStream *T, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)T; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI ws_unlock(IStream *T, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)T; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI ws_stat(IStream *T, STATSTG *st, DWORD flags)
{
    WavStream *s = (WavStream *)T;
    (void)flags;
    if (!st) return E_POINTER;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = s->len;
    return S_OK;
}
static HRESULT WINAPI ws_clone(IStream *T, IStream **pp) { (void)T; if (pp) *pp = NULL; return E_NOTIMPL; }

static IStreamVtbl kWavStreamVtbl = {
    ws_qi, ws_addref, ws_release, ws_read, ws_write, ws_seek, ws_setsize,
    ws_copyto, ws_commit, ws_revert, ws_lock, ws_unlock, ws_stat, ws_clone
};

static BYTE *make_wav_buf(ULONG pcm_bytes, ULONG *out_total)
{
    ULONG total = 44u + pcm_bytes;
    BYTE *b = (BYTE *)calloc(1, total);
    if (!b) return NULL;
    memcpy(b + 0, "RIFF", 4);
    *(DWORD *)(b + 4) = total - 8u;
    memcpy(b + 8, "WAVEfmt ", 8);
    *(DWORD *)(b + 16) = 16u;
    *(WORD *)(b + 20) = 1u;          /* PCM */
    *(WORD *)(b + 22) = 1u;          /* mono */
    *(DWORD *)(b + 24) = 8000u;      /* 8 kHz */
    *(DWORD *)(b + 28) = 16000u;     /* byte rate */
    *(WORD *)(b + 32) = 2u;          /* block align */
    *(WORD *)(b + 34) = 16u;         /* bits per sample */
    memcpy(b + 36, "data", 4);
    *(DWORD *)(b + 40) = pcm_bytes;
    *out_total = total;
    return b;
}

static void test_wmvcore_syncreader_reentrant(void)
{
    HMODULE hwmv = LoadLibraryA("wmvcore.dll");
    CHECK(hwmv != NULL, "LoadLibrary(wmvcore.dll)");
    if (!hwmv) return;
    typedef HRESULT (WINAPI *pWMCreateSyncReader)(IUnknown *, DWORD, L_IWMSyncReader **);
    pWMCreateSyncReader fnCreate = (pWMCreateSyncReader)(void *)GetProcAddress(hwmv, "WMCreateSyncReader");
    CHECK(fnCreate != NULL, "GetProcAddress(WMCreateSyncReader)");
    if (!fnCreate) return;

    ULONG wav_len = 0;
    BYTE *wav = make_wav_buf(1024u * 1024u, &wav_len);
    CHECK(wav != NULL, "alloc wav");
    if (!wav) return;

    /* 1a. Reentrant Release() inside IStream::Read during SyncReader::OpenStream */
    {
        L_IWMSyncReader *sr = NULL;
        HRESULT hr = fnCreate(NULL, 0, &sr);
        CHECK(SUCCEEDED(hr) && sr != NULL, "WMCreateSyncReader(1a) hr=0x%08lx", (unsigned long)hr);
        if (sr) {
            WavStream st = { { &kWavStreamVtbl }, 1, wav, wav_len, 0, (IUnknown *)sr, 1, 0, 0xFFFFFFFFu };
            hr = sr->lpVtbl->OpenStream(sr, &st.iface);
            CHECK(st.triggered == 1 && st.rel_ret >= 1 && st.rel_ret != 0xFFFFFFFFu,
                  "SyncReader::OpenStream self_pin: hr=0x%08lx trig=%ld rel_ret=%lu",
                  (unsigned long)hr, (long)st.triggered, (unsigned long)st.rel_ret);
            if (!st.triggered) sr->lpVtbl->Release(sr);
        }
    }

    /* 1b. Reentrant Release() inside IStream::Read during SyncReader::GetNextSample */
    {
        L_IWMSyncReader *sr = NULL;
        HRESULT hr = fnCreate(NULL, 0, &sr);
        CHECK(SUCCEEDED(hr) && sr != NULL, "WMCreateSyncReader(1b) hr=0x%08lx", (unsigned long)hr);
        if (sr) {
            WavStream st = { { &kWavStreamVtbl }, 1, wav, wav_len, 0, NULL, 0, 0, 0xFFFFFFFFu };
            hr = sr->lpVtbl->OpenStream(sr, &st.iface);
            CHECK(SUCCEEDED(hr), "SyncReader::OpenStream(1b) hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr)) {
                (void)sr->lpVtbl->SetRange(sr, 300000000ULL, 0);
                st.reentrant_target = (IUnknown *)sr;
                InterlockedExchange(&st.arm_mode, 1);
                for (int i = 0; i < 64 && !st.triggered; i++) {
                    IUnknown *smp = NULL;
                    ULONGLONG ts = 0, dur = 0;
                    DWORD flags = 0, out_n = 0;
                    WORD st_out = 0;
                    HRESULT ghr = sr->lpVtbl->GetNextSample(sr, 0, &smp, &ts, &dur, &flags, &out_n, &st_out);
                    if (smp) IUnknown_Release(smp);
                    if (FAILED(ghr)) break;
                }
                CHECK(st.triggered == 1 && st.rel_ret >= 1 && st.rel_ret != 0xFFFFFFFFu,
                      "SyncReader::GetNextSample self_pin: trig=%ld rel_ret=%lu",
                      (long)st.triggered, (unsigned long)st.rel_ret);
                if (!st.triggered) sr->lpVtbl->Release(sr);
            } else {
                sr->lpVtbl->Release(sr);
            }
        }
    }

    /* 1c. SetRange succeeds & reentrant Release() inside IStream::Release during SyncReader::Close */
    {
        L_IWMSyncReader *sr = NULL;
        HRESULT hr = fnCreate(NULL, 0, &sr);
        CHECK(SUCCEEDED(hr) && sr != NULL, "WMCreateSyncReader(1c) hr=0x%08lx", (unsigned long)hr);
        if (sr) {
            WavStream st = { { &kWavStreamVtbl }, 1, wav, wav_len, 0, NULL, 0, 0, 0xFFFFFFFFu };
            hr = sr->lpVtbl->OpenStream(sr, &st.iface);
            CHECK(SUCCEEDED(hr), "SyncReader::OpenStream(1c) hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr)) {
                CHECK(SUCCEEDED(sr->lpVtbl->SetRange(sr, 300000000ULL, 0)), "SyncReader::SetRange(1c)");
                st.reentrant_target = (IUnknown *)sr;
                InterlockedExchange(&st.arm_mode, 4); /* fire on IStream::Release inside Close() */
                hr = sr->lpVtbl->Close(sr);
                CHECK(SUCCEEDED(hr) && st.triggered == 1 && st.rel_ret >= 1 && st.rel_ret != 0xFFFFFFFFu,
                      "SyncReader::Close self_pin: hr=0x%08lx trig=%ld rel_ret=%lu",
                      (unsigned long)hr, (long)st.triggered, (unsigned long)st.rel_ret);
                if (!st.triggered) sr->lpVtbl->Release(sr);
            } else {
                sr->lpVtbl->Release(sr);
            }
        }
    }

    free(wav);
}

/* ============================================================================
 * 2. H29-CMC-03 #5: MimeBodyImpl::GetData bad vtable slots
 * ============================================================================ */
static const GUID kCLSID_IMimeBody_29 = { 0xfd853cdb, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
static const GUID kIID_IMimeBody_29   = { 0xc558834c, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };

static HRESULT WINAPI zero_stat(IStream *T, STATSTG *st, DWORD flags)
{
    (void)T; (void)flags;
    if (!st) return E_POINTER;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = 0;
    return S_OK;
}

static void test_mimebody_bad_vtable(void)
{
    void ***body = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_IMimeBody_29, NULL, CLSCTX_INPROC_SERVER, &kIID_IMimeBody_29, (void **)&body);
    CHECK(hr == S_OK && body != NULL, "CoCreateInstance(IMimeBody) hr=0x%08lx", (unsigned long)hr);
    if (!body) return;

    static const BYTE kPayload[] = "hello-mime-h29";
    IStreamVtbl mut_vt = kWavStreamVtbl;
    WavStream st = { { &mut_vt }, 1, kPayload, (ULONG)(sizeof(kPayload) - 1), 0, NULL, 0, 0, 0 };

    typedef HRESULT (WINAPI *pSetData)(void *, DWORD, LPCSTR, LPCSTR, REFIID, void *);
    typedef HRESULT (WINAPI *pGetData)(void *, DWORD, void **);
    hr = ((pSetData)(*body)[37])(body, 4 /* IET_BINARY */, "text", "plain", &IID_IStream, &st.iface);
    CHECK(hr == S_OK, "MimeBody::SetData hr=0x%08lx", (unsigned long)hr);

    void *out_stm = NULL;
    /* Corrupt Stat (slot 12) -> GetData(IET_CURRENT) returns E_POINTER safely */
    mut_vt.Stat = NULL;
    hr = ((pGetData)(*body)[36])(body, 10 /* IET_CURRENT */, &out_stm);
    CHECK(hr == E_POINTER && out_stm == NULL, "GetData(IET_CURRENT) bad Stat hr=0x%08lx", (unsigned long)hr);

    /* Stat returns 0 size, corrupt Seek (slot 5) -> GetData(IET_CURRENT) & GetData(IET_BASE64) return E_POINTER */
    mut_vt.Stat = zero_stat;
    *(void **)&mut_vt.Seek = (void *)(uintptr_t)0x1234;
    hr = ((pGetData)(*body)[36])(body, 10 /* IET_CURRENT */, &out_stm);
    CHECK(hr == E_POINTER && out_stm == NULL, "GetData(IET_CURRENT) bad Seek hr=0x%08lx", (unsigned long)hr);
    hr = ((pGetData)(*body)[36])(body, 1 /* IET_BASE64 */, &out_stm);
    CHECK(hr == E_POINTER && out_stm == NULL, "GetData(IET_BASE64) bad Seek hr=0x%08lx", (unsigned long)hr);

    /* Restore Seek, corrupt Read (slot 3) -> GetData(IET_BASE64) returns E_POINTER */
    mut_vt.Seek = ws_seek;
    *(void **)&mut_vt.Read = (void *)(uintptr_t)0x1234;
    hr = ((pGetData)(*body)[36])(body, 1 /* IET_BASE64 */, &out_stm);
    CHECK(hr == E_POINTER && out_stm == NULL, "GetData(IET_BASE64) bad Read hr=0x%08lx", (unsigned long)hr);

    /* Restore valid vtable before releasing body */
    mut_vt = kWavStreamVtbl;
    IUnknown_Release((IUnknown *)body);
}

/* ============================================================================
 * 3. H29-CMC-04 #4 & H29-CMC-09 #3: WebBrowser::Invoke > 4096 args
 * ============================================================================ */
static const CLSID kCLSID_WebBrowser_29 = { 0x8856F961, 0x340A, 0x11D0, { 0xA9, 0x6B, 0x00, 0xC0, 0x4F, 0xD7, 0x05, 0xA2 } };

static void test_webbrowser_invoke_many_args(void)
{
    IWebBrowser2 *wb = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_WebBrowser_29, NULL, CLSCTX_INPROC_SERVER, &IID_IWebBrowser2, (void **)&wb);
    CHECK(hr == S_OK && wb != NULL, "CoCreateInstance(CLSID_WebBrowser) hr=0x%08lx", (unsigned long)hr);
    if (!wb) return;

    VARIANT url;
    VariantInit(&url);
    url.vt = VT_BSTR;
    url.bstrVal = SysAllocString(L"about:blank");
    (void)IWebBrowser2_Navigate2(wb, &url, NULL, NULL, NULL, NULL);
    SysFreeString(url.bstrVal);

    IDispatch *doc_disp = NULL;
    hr = IWebBrowser2_get_Document(wb, &doc_disp);
    CHECK(hr == S_OK && doc_disp != NULL, "WebBrowser::get_Document hr=0x%08lx", (unsigned long)hr);
    if (doc_disp) {
        const UINT N = 4200;
        VARIANT *args = (VARIANT *)calloc(N, sizeof(VARIANT));
        CHECK(args != NULL, "alloc 4200 VARIANTs");
        if (args) {
            for (UINT i = 0; i < N; i++) {
                args[i].vt = VT_I4;
                args[i].lVal = 1;
            }
            DISPPARAMS dp = { args, NULL, N, 0 };
            VARIANT res; VariantInit(&res);
            EXCEPINFO ei; memset(&ei, 0, sizeof(ei));
            hr = IDispatch_Invoke(doc_disp, 1054 /* write */, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, &ei, NULL);
            CHECK(hr == S_OK, "WebBrowser document.write(4200 args) hr=0x%08lx", (unsigned long)hr);
            VariantClear(&res);

            /* Overflow / unreadable large cArgs must reject safely without abort */
            DISPPARAMS bad_dp = { args, NULL, 0x7FFFFFFFu, 0 };
            hr = IDispatch_Invoke(doc_disp, 1054, &IID_NULL, 0, DISPATCH_METHOD, &bad_dp, &res, &ei, NULL);
            CHECK(hr == E_INVALIDARG, "WebBrowser document.write(0x7FFFFFFF) hr=0x%08lx", (unsigned long)hr);
            free(args);
        }
        IDispatch_Release(doc_disp);
    }
    IWebBrowser2_Release(wb);
}

/* ============================================================================
 * 4. H29-CMC-09 #2: mshtml_location HtmlWindow::invoke_post_message > 64 args
 * ============================================================================ */
static const CLSID kCLSID_HTMLDocument_29 = { 0x25336920, 0x03F9, 0x11CF, { 0x8F, 0xD0, 0x00, 0xAA, 0x00, 0x68, 0x6F, 0x13 } };

static void test_mshtml_postmessage_many_args(void)
{
    IHTMLDocument2 *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument_29, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance(CLSID_HTMLDocument) hr=0x%08lx", (unsigned long)hr);
    if (!doc) return;

    static const char kHtml[] = "<!DOCTYPE html><html><head><meta http-equiv=\"X-UA-Compatible\" content=\"IE=9\"></head><body></body></html>";
    IPersistStreamInit *psi = NULL;
    if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi)) && psi) {
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sizeof(kHtml) - 1);
        if (hg) {
            void *p = GlobalLock(hg);
            if (p) { memcpy(p, kHtml, sizeof(kHtml) - 1); GlobalUnlock(hg); }
            IStream *stm = NULL;
            if (SUCCEEDED(CreateStreamOnHGlobal(hg, TRUE, &stm)) && stm) {
                (void)IPersistStreamInit_Load(psi, stm);
                IStream_Release(stm);
            } else {
                GlobalFree(hg);
            }
        }
        IPersistStreamInit_Release(psi);
    }

    IHTMLWindow2 *win = NULL;
    hr = IHTMLDocument2_get_parentWindow(doc, &win);
    CHECK(hr == S_OK && win != NULL, "get_parentWindow hr=0x%08lx", (unsigned long)hr);
    if (win) {
        IDispatch *wd = NULL;
        hr = IHTMLWindow2_QueryInterface(win, &IID_IDispatch, (void **)&wd);
        CHECK(hr == S_OK && wd != NULL, "window QI IDispatch hr=0x%08lx", (unsigned long)hr);
        if (wd) {
            LPOLESTR name = (LPOLESTR)L"postMessage";
            DISPID id_pm = 0;
            hr = IDispatch_GetIDsOfNames(wd, &IID_NULL, &name, 1, 0, &id_pm);
            CHECK(hr == S_OK, "GetIDsOfNames(postMessage) hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK) {
                const UINT N = 80;
                VARIANT args[80];
                for (UINT i = 0; i < N; i++) {
                    VariantInit(&args[i]);
                    args[i].vt = VT_I4;
                    args[i].lVal = (LONG)i;
                }
                BSTR bmsg = SysAllocString(L"h29-msg");
                BSTR borig = SysAllocString(L"*");
                args[N - 1].vt = VT_BSTR; args[N - 1].bstrVal = bmsg;
                args[0].vt = VT_BSTR; args[0].bstrVal = borig;

                DISPPARAMS dp = { args, NULL, N, 0 };
                hr = IDispatch_Invoke(wd, id_pm, &IID_NULL, 0, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
                CHECK(hr == S_OK, "postMessage(80 args) hr=0x%08lx", (unsigned long)hr);

                /* Overflowing cArgs must be rejected cleanly */
                DISPPARAMS bad_dp = { args, NULL, 0x40000001u, 0 };
                hr = IDispatch_Invoke(wd, id_pm, &IID_NULL, 0, DISPATCH_METHOD, &bad_dp, NULL, NULL, NULL);
                CHECK(hr == E_INVALIDARG, "postMessage(overflow cArgs) hr=0x%08lx", (unsigned long)hr);

                SysFreeString(bmsg);
                SysFreeString(borig);
            }
            IDispatch_Release(wd);
        }
        IHTMLWindow2_Release(win);
    }
    IHTMLDocument2_Release(doc);
}

/* ============================================================================
 * 5. H29-CMC-04 #3 & H29-CMC-09 #5: SetVirtualDiskMetadata > 1 MiB
 * ============================================================================ */
static void test_virtdisk_metadata_large(void)
{
    HMODULE m = LoadLibraryA("virtdisk.dll");
    CHECK(m != NULL, "LoadLibrary(virtdisk.dll)");
    if (!m) return;

    typedef struct { ULONG DeviceId; GUID VendorId; } VST;
    typedef DWORD (WINAPI *pOpen)(VST *, LPCWSTR, DWORD, DWORD, void *, HANDLE *);
    typedef DWORD (WINAPI *pSetMeta)(HANDLE, const GUID *, ULONG, const void *);
    typedef DWORD (WINAPI *pGetMeta)(HANDLE, const GUID *, ULONG *, void *);
    pOpen fnOpen = (pOpen)(void *)GetProcAddress(m, "OpenVirtualDisk");
    pSetMeta fnSet = (pSetMeta)(void *)GetProcAddress(m, "SetVirtualDiskMetadata");
    pGetMeta fnGet = (pGetMeta)(void *)GetProcAddress(m, "GetVirtualDiskMetadata");
    CHECK(fnOpen && fnSet && fnGet, "virtdisk exports");
    if (!fnOpen || !fnSet || !fnGet) return;

    WCHAR tmpdir[MAX_PATH], vdpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(vdpath, L"%sh29_meta_%lu.vhdx", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(vdpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (hf != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(hf, "vhdxfile01234567", 16, &w, NULL); CloseHandle(hf); }

    VST vst = { 3, { 0xEC984AEC, 0xA0F9, 0x47E9, { 0x90, 0x1F, 0x71, 0x41, 0x5A, 0x66, 0x34, 0x5B } } };
    HANDLE hvd = INVALID_HANDLE_VALUE;
    DWORD rc = fnOpen(&vst, vdpath, 0, 0, NULL, &hvd);
    CHECK(rc == ERROR_SUCCESS && hvd != INVALID_HANDLE_VALUE, "OpenVirtualDisk rc=%lu", (unsigned long)rc);
    if (rc == ERROR_SUCCESS && hvd != INVALID_HANDLE_VALUE) {
        const ULONG sz = 1048576u + 4096u;
        BYTE *inb = (BYTE *)malloc(sz);
        BYTE *outb = (BYTE *)calloc(1, sz);
        CHECK(inb && outb, "alloc >1MiB metadata buffers");
        if (inb && outb) {
            for (ULONG i = 0; i < sz; i++) inb[i] = (BYTE)((i * 31u + 7u) & 0xFFu);
            GUID mk = { 0x29000001, 2, 3, { 9, 8, 7, 6, 5, 4, 3, 2 } };
            rc = fnSet(hvd, &mk, sz, inb);
            CHECK(rc == ERROR_SUCCESS, "SetVirtualDiskMetadata(>1MiB) rc=%lu", (unsigned long)rc);
            ULONG got = sz;
            rc = fnGet(hvd, &mk, &got, outb);
            CHECK(rc == ERROR_SUCCESS && got == sz && memcmp(inb, outb, sz) == 0,
                  "GetVirtualDiskMetadata(>1MiB) rc=%lu got=%lu", (unsigned long)rc, (unsigned long)got);
        }
        free(inb);
        free(outb);
        CloseHandle(hvd);
    }
    DeleteFileW(vdpath);
}

/* ============================================================================
 * 6. H29-CMC-09 #6: p4_tail_w4 IMimeHeaderTable AppendRow & SetRowData > 65536
 * ============================================================================ */
static void test_mime_header_table_large(void)
{
    HMODULE h = LoadLibraryA("inetcomm.dll");
    CHECK(h != NULL, "LoadLibrary(inetcomm.dll)");
    if (!h) return;
    typedef HRESULT (WINAPI *pCreateHT)(void **);
    pCreateHT fnHT = (pCreateHT)(void *)GetProcAddress(h, "MimeOleCreateHeaderTable");
    CHECK(fnHT != NULL, "GetProcAddress(MimeOleCreateHeaderTable)");
    if (!fnHT) return;

    void ***ht = NULL;
    HRESULT hr = fnHT((void **)&ht);
    CHECK(hr == S_OK && ht != NULL, "MimeOleCreateHeaderTable hr=0x%08lx", (unsigned long)hr);
    if (!ht) return;

    typedef HRESULT (WINAPI *pAppendRow)(void *, LPCSTR, DWORD, LPCSTR, ULONG, HANDLE *);
    typedef HRESULT (WINAPI *pGetRowData)(void *, HANDLE, DWORD, LPSTR *, ULONG *);
    typedef HRESULT (WINAPI *pSetRowData)(void *, HANDLE, DWORD, LPCSTR, ULONG);

    const ULONG n1 = 70000u, n2 = 72000u;
    char *b1 = (char *)malloc(n1 + 1);
    char *b2 = (char *)malloc(n2 + 1);
    CHECK(b1 && b2, "alloc >64KiB row buffers");
    if (b1 && b2) {
        memset(b1, 'A', n1); b1[n1] = 0;
        memset(b2, 'B', n2); b2[n2] = 0;
        HANDLE hrow = NULL;
        hr = ((pAppendRow)(*ht)[11])(ht, "X-H29-Large", 0, b1, n1, &hrow);
        CHECK(hr == S_OK && hrow != NULL, "AppendRow(70000) hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && hrow) {
            LPSTR got = NULL;
            ULONG got_len = 0;
            hr = ((pGetRowData)(*ht)[13])(ht, hrow, 0, &got, &got_len);
            CHECK(hr == S_OK && got != NULL && got_len == n1 && memcmp(got, b1, n1) == 0,
                  "GetRowData(70000) hr=0x%08lx len=%lu", (unsigned long)hr, (unsigned long)got_len);
            if (got) CoTaskMemFree(got);

            hr = ((pSetRowData)(*ht)[14])(ht, hrow, 0, b2, n2);
            CHECK(hr == S_OK, "SetRowData(72000) hr=0x%08lx", (unsigned long)hr);
            got = NULL; got_len = 0;
            hr = ((pGetRowData)(*ht)[13])(ht, hrow, 0, &got, &got_len);
            CHECK(hr == S_OK && got != NULL && got_len == n2 && memcmp(got, b2, n2) == 0,
                  "GetRowData(72000) hr=0x%08lx len=%lu", (unsigned long)hr, (unsigned long)got_len);
            if (got) CoTaskMemFree(got);
        }
    }
    free(b1);
    free(b2);
    IUnknown_Release((IUnknown *)ht);
}

/* ============================================================================
 * 7. H29-CMC-04 #5/#6 & H29-CMC-09 #1: serialui, npptools, shlwapi
 * ============================================================================ */
static void test_commconfig_npp_shlwapi(void)
{
    /* serialui drvSetDefaultCommConfigW > 64 KiB */
    HMODULE hser = LoadLibraryA("serialui.dll");
    CHECK(hser != NULL, "LoadLibrary(serialui.dll)");
    if (hser) {
        typedef DWORD (WINAPI *pSetCCW)(LPCWSTR, LPCOMMCONFIG, DWORD);
        typedef DWORD (WINAPI *pGetCCW)(LPCWSTR, LPCOMMCONFIG, DWORD *);
        pSetCCW fnSet = (pSetCCW)(void *)GetProcAddress(hser, "drvSetDefaultCommConfigW");
        pGetCCW fnGet = (pGetCCW)(void *)GetProcAddress(hser, "drvGetDefaultCommConfigW");
        if (fnSet && fnGet) {
            const DWORD sz = 70000u;
            BYTE *buf = (BYTE *)calloc(1, sz);
            BYTE *out = (BYTE *)calloc(1, sz);
            if (buf && out) {
                ((LPCOMMCONFIG)buf)->dwSize = sz;
                ((LPCOMMCONFIG)buf)->wVersion = 1;
                buf[sz - 1] = 0x5Au;
                DWORD rc = fnSet(L"COM1", (LPCOMMCONFIG)buf, sz);
                CHECK(rc == ERROR_SUCCESS, "drvSetDefaultCommConfigW(70000) rc=%lu", (unsigned long)rc);
                DWORD got = sz;
                rc = fnGet(L"COM1", (LPCOMMCONFIG)out, &got);
                CHECK(rc == ERROR_SUCCESS && got == sz && out[sz - 1] == 0x5Au,
                      "drvGetDefaultCommConfigW(70000) rc=%lu got=%lu", (unsigned long)rc, (unsigned long)got);
            }
            free(buf);
            free(out);
        }
    }

    /* npptools SetNPPEtypeSapFilter */
    HMODULE hnpp = LoadLibraryA("npptools.dll");
    CHECK(hnpp != NULL, "LoadLibrary(npptools.dll)");
    if (hnpp) {
        typedef DWORD (WINAPI *pCreateBlob)(void **);
        typedef DWORD (WINAPI *pDestroyBlob)(void *);
        typedef DWORD (WINAPI *pSetFilter)(void *, WORD, WORD, const BYTE *, const WORD *, DWORD, void *);
        pCreateBlob fnCr = (pCreateBlob)(void *)GetProcAddress(hnpp, "CreateBlob");
        pDestroyBlob fnDs = (pDestroyBlob)(void *)GetProcAddress(hnpp, "DestroyBlob");
        pSetFilter fnSf = (pSetFilter)(void *)GetProcAddress(hnpp, "SetNPPEtypeSapFilter");
        if (fnCr && fnDs && fnSf) {
            void *blob = NULL;
            if (fnCr(&blob) == 0 && blob) {
                BYTE saps[4] = { 0xAA, 0xBB, 0xCC, 0xDD };
                WORD etypes[2] = { 0x0800, 0x0806 };
                DWORD rc = fnSf(blob, 4, 2, saps, etypes, 1, NULL);
                CHECK(rc == 0, "SetNPPEtypeSapFilter rc=%lu", (unsigned long)rc);
                fnDs(blob);
            }
        }
    }

    /* shlwapi SHGetAppCompatFlags / MLLoadLibraryW / MLBuildResURLW dynamic path */
    HMODULE hshl = LoadLibraryA("shlwapi.dll");
    CHECK(hshl != NULL, "LoadLibrary(shlwapi.dll)");
    if (hshl) {
        typedef DWORD (WINAPI *pAppCompat)(DWORD);
        typedef HMODULE (WINAPI *pMLLoadW)(LPCWSTR, HMODULE, DWORD);
        typedef BOOL (WINAPI *pMLFree)(HMODULE);
        typedef HRESULT (WINAPI *pMLBuildW)(LPCWSTR, HMODULE, DWORD, LPCWSTR, LPWSTR, DWORD);
        pAppCompat fnAC = (pAppCompat)(void *)GetProcAddress(hshl, "SHGetAppCompatFlags");
        pMLLoadW fnLoad = (pMLLoadW)(void *)GetProcAddress(hshl, "MLLoadLibraryW");
        pMLFree fnFree = (pMLFree)(void *)GetProcAddress(hshl, "MLFreeLibrary");
        pMLBuildW fnRes = (pMLBuildW)(void *)GetProcAddress(hshl, "MLBuildResURLW");
        CHECK(fnAC && fnLoad && fnFree && fnRes, "shlwapi exports");
        if (fnAC) (void)fnAC(0);
        if (fnLoad && fnFree) {
            HMODULE hk = fnLoad(L"kernel32.dll", GetModuleHandleW(NULL), 0);
            CHECK(hk != NULL, "MLLoadLibraryW(kernel32.dll)");
            if (hk) fnFree(hk);
        }
        if (fnRes) {
            WCHAR url[1024] = { 0 };
            HRESULT hr = fnRes(L"kernel32.dll", GetModuleHandleW(NULL), 0, L"1", url, 1024);
            CHECK(hr == S_OK && wcsncmp(url, L"res://", 6) == 0, "MLBuildResURLW hr=0x%08lx", (unsigned long)hr);
        }
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_wmvcore_syncreader_reentrant();
    test_mimebody_bad_vtable();
    test_webbrowser_invoke_many_args();
    test_mshtml_postmessage_many_args();
    test_virtdisk_metadata_large();
    test_mime_header_table_large();
    test_commconfig_npp_shlwapi();

    CoUninitialize();
    printf("checks=%d fails=%d\n", g_checks, g_fails);
    if (g_fails == 0) printf("TEST_H29_WMV_MF_SAT_1440 OK\n");
    return g_fails ? 1 : 0;
}

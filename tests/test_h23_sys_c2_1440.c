/* Bug Hunt 23 — Systemic Class 2 P0 (UnwindUndo at_end=false under TerminateThread)
 * + wldap32 P1 (SEH unwind leaks across TLS callbacks)
 * + mfreader P1 (truncated IMFMediaType vtable probes + AppCall/CallRefs)
 *
 * Modes:
 *   default:     Class 2 TerminateThread + SEH unwind + end-to-end contracts
 *                (powrprof, mlang, mapi32, dsound, mf_ext, mfreader, richedit, d3drm)
 *                + mfreader P1 truncated IMFMediaType vtable probes
 *   tls <port>:  wldap32 Class 2 TerminateThread during SSL_connect + P1 SEH unwind
 *                across VERIFYSERVERCERT (LDAPS long host/tokens + StartTLS A/W controls/sni)
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <winldap.h>
#include <wincrypt.h>
#include <richedit.h>
#include <setjmp.h>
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

#define EXC_H23C2 0xE023C201u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;
static DWORD g_seh_code = 0;

static LONG CALLBACK h23_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != EXC_H23C2 && code != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid || !InterlockedCompareExchange(&g_seh_armed, 0, 0))
        return EXCEPTION_CONTINUE_SEARCH;
    g_seh_code = code;
    InterlockedExchange(&g_seh_armed, 0);
    longjmp(g_seh_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    g_seh_code = 0; \
    g_seh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_seh_jb)) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    InterlockedExchange(&g_seh_armed, 0); \
} while (0)

/* =========================================================================
 * Reusable streaming IStream (supports chunked growth, SEH throw, and
 * TerminateThread pause-in-Read after N chunks).
 * ========================================================================= */
typedef struct {
    IStream iface;
    LONG refs;
    const BYTE *data;
    ULONG size;
    ULONG pos;
    ULONG chunk_cap;
    int throw_at_call;
    int pause_at_call;
    int calls;
    HANDLE ev_ready;
} MockStream;

static HRESULT WINAPI ms_QI(IStream *T, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        *ppv = T;
        IStream_AddRef(T);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_AddRef(IStream *T) { return (ULONG)InterlockedIncrement(&((MockStream *)T)->refs); }
static ULONG WINAPI ms_Release(IStream *T) { return (ULONG)InterlockedDecrement(&((MockStream *)T)->refs); }
static HRESULT WINAPI ms_Read(IStream *T, void *pv, ULONG cb, ULONG *pcbRead)
{
    MockStream *m = (MockStream *)T;
    m->calls++;
    if (m->throw_at_call > 0 && m->calls == m->throw_at_call)
        RaiseException(EXC_H23C2, 0, 0, NULL);
    if (m->pause_at_call > 0 && m->calls >= m->pause_at_call) {
        if (m->ev_ready) SetEvent(m->ev_ready);
        Sleep(10000);
    }
    ULONG rem = m->pos < m->size ? m->size - m->pos : 0;
    ULONG take = cb < rem ? cb : rem;
    if (m->chunk_cap && take > m->chunk_cap) take = m->chunk_cap;
    if (take && m->data) memcpy(pv, m->data + m->pos, take);
    m->pos += take;
    if (pcbRead) *pcbRead = take;
    return take < cb ? S_FALSE : S_OK;
}
static HRESULT WINAPI ms_Write(IStream *T, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    (void)T; (void)pv;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI ms_Seek(IStream *T, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newpos)
{
    MockStream *m = (MockStream *)T;
    LONGLONG base = origin == STREAM_SEEK_SET ? 0 : (origin == STREAM_SEEK_CUR ? (LONGLONG)m->pos : (LONGLONG)m->size);
    LONGLONG np = base + move.QuadPart;
    if (np < 0) np = 0;
    if (np > (LONGLONG)m->size) np = (LONGLONG)m->size;
    m->pos = (ULONG)np;
    if (newpos) newpos->QuadPart = m->pos;
    return S_OK;
}
static HRESULT WINAPI ms_SetSize(IStream *T, ULARGE_INTEGER n) { (void)T; (void)n; return S_OK; }
static HRESULT WINAPI ms_CopyTo(IStream *T, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)T; (void)p; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI ms_Commit(IStream *T, DWORD f) { (void)T; (void)f; return S_OK; }
static HRESULT WINAPI ms_Revert(IStream *T) { (void)T; return E_NOTIMPL; }
static HRESULT WINAPI ms_LockRegion(IStream *T, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)T; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI ms_UnlockRegion(IStream *T, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)T; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI ms_Stat(IStream *T, STATSTG *s, DWORD f)
{
    MockStream *m = (MockStream *)T;
    (void)f;
    if (!s) return E_POINTER;
    memset(s, 0, sizeof(*s));
    s->type = STGTY_STREAM;
    s->cbSize.QuadPart = m->size;
    return S_OK;
}
static HRESULT WINAPI ms_Clone(IStream *T, IStream **pp) { (void)T; (void)pp; return E_NOTIMPL; }

static IStreamVtbl g_ms_vtbl = {
    ms_QI, ms_AddRef, ms_Release, ms_Read, ms_Write, ms_Seek, ms_SetSize,
    ms_CopyTo, ms_Commit, ms_Revert, ms_LockRegion, ms_UnlockRegion, ms_Stat, ms_Clone
};

static void init_mock_stream(MockStream *m, const BYTE *data, ULONG size, ULONG chunk_cap)
{
    memset(m, 0, sizeof(*m));
    m->iface.lpVtbl = &g_ms_vtbl;
    m->refs = 1;
    m->data = data;
    m->size = size;
    m->chunk_cap = chunk_cap;
}

/* =========================================================================
 * T1a: powrprof EnumPwrSchemes (Class 2 #13)
 * ========================================================================= */
typedef BOOLEAN (CALLBACK *pwr_cb_t)(UINT, DWORD, LPWSTR, DWORD, LPWSTR, void *, LPARAM);
typedef BOOLEAN (WINAPI *pfn_EnumPwrSchemes)(pwr_cb_t, LPARAM);

static volatile LONG g_pwr_count = 0;

static BOOLEAN CALLBACK pwr_cb_count(UINT id, DWORD ns, LPWSTR nm, DWORD ds, LPWSTR desc, void *pol, LPARAM lp)
{
    (void)id; (void)ns; (void)nm; (void)ds; (void)desc; (void)pol; (void)lp;
    InterlockedIncrement(&g_pwr_count);
    return TRUE;
}
static BOOLEAN CALLBACK pwr_cb_throw(UINT id, DWORD ns, LPWSTR nm, DWORD ds, LPWSTR desc, void *pol, LPARAM lp)
{
    (void)id; (void)ns; (void)nm; (void)ds; (void)desc; (void)pol; (void)lp;
    RaiseException(EXC_H23C2, 0, 0, NULL);
    return TRUE;
}
static BOOLEAN CALLBACK pwr_cb_pause(UINT id, DWORD ns, LPWSTR nm, DWORD ds, LPWSTR desc, void *pol, LPARAM lp)
{
    (void)id; (void)ns; (void)nm; (void)ds; (void)desc; (void)pol;
    SetEvent((HANDLE)(uintptr_t)lp);
    Sleep(10000);
    return TRUE;
}

typedef struct {
    pfn_EnumPwrSchemes fn;
    HANDLE ev;
    int spin;
} PwrThreadArg;

static DWORD WINAPI pwr_term_worker(void *p)
{
    PwrThreadArg *a = (PwrThreadArg *)p;
    if (a->spin) {
        SetEvent(a->ev);
        for (;;) a->fn(pwr_cb_count, 0);
    } else {
        a->fn(pwr_cb_pause, (LPARAM)(uintptr_t)a->ev);
    }
    return 0;
}

static void test_powrprof(void)
{
    HMODULE h = LoadLibraryA("powrprof.dll");
    pfn_EnumPwrSchemes pEnum = h ? (pfn_EnumPwrSchemes)(void *)GetProcAddress(h, "EnumPwrSchemes") : NULL;
    CHECK(pEnum != NULL, "powrprof EnumPwrSchemes missing");
    if (!pEnum) return;

    g_pwr_count = 0;
    CHECK(pEnum(pwr_cb_count, 0) != 0 && g_pwr_count >= 1, "EnumPwrSchemes normal count=%ld", (long)g_pwr_count);

    int caught = 0;
    RUN_CATCH(caught, { pEnum(pwr_cb_throw, 0); });
    CHECK(caught == 1 && g_seh_code == EXC_H23C2, "EnumPwrSchemes SEH caught=%d", caught);

    /* TerminateThread both inside callback and during active loop alloc/free */
    for (int mode = 0; mode < 2; mode++) {
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        PwrThreadArg arg = { pEnum, ev, mode };
        HANDLE th = CreateThread(NULL, 0, pwr_term_worker, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread powrprof");
        if (th) {
            WaitForSingleObject(ev, 2000);
            if (mode == 1) Sleep(10);
            CHECK(TerminateThread(th, 1) != 0, "TerminateThread powrprof mode=%d", mode);
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "Wait powrprof mode=%d", mode);
            CloseHandle(th);
        }
        CloseHandle(ev);
    }
    /* Verify guest heap and EnumPwrSchemes are not deadlocked/corrupted */
    void *hp = HeapAlloc(GetProcessHeap(), 0, 256);
    CHECK(hp != NULL, "HeapAlloc after powrprof TerminateThread");
    if (hp) HeapFree(GetProcessHeap(), 0, hp);
    g_pwr_count = 0;
    CHECK(pEnum(pwr_cb_count, 0) != 0 && g_pwr_count >= 1, "EnumPwrSchemes post-TerminateThread");
}

/* =========================================================================
 * T1b: mlang IMultiLanguage3 stream methods (Class 2 #9, #10, #11)
 * ========================================================================= */
static const GUID L_CLSID_CMultiLanguage = { 0x275C23E2, 0x3747, 0x11D0, { 0x9F, 0xEA, 0x00, 0xAA, 0x00, 0x3F, 0x86, 0x46 } };
static const GUID L_IID_IMultiLanguage3  = { 0x4E5868AB, 0xB157, 0x4623, { 0x9A, 0xCC, 0x6A, 0x1D, 0x9C, 0xAE, 0xBE, 0x04 } };

typedef struct { UINT nLangID; UINT nCodePage; INT nDocPercent; INT nConfidence; } DetectEncodingInfo_;

typedef struct IML3_ IML3_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IML3_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IML3_ *);
    ULONG   (WINAPI *Release)(IML3_ *);
    void *pad[15];
    HRESULT (WINAPI *ConvertStringInIStream)(IML3_ *, DWORD *, DWORD, WCHAR *, DWORD, DWORD, IStream *, IStream *);
    void *pad2[2];
    HRESULT (WINAPI *DetectCodepageInIStream)(IML3_ *, DWORD, DWORD, IStream *, DetectEncodingInfo_ *, int *);
    void *pad3[8];
    HRESULT (WINAPI *DetectOutboundCodePage)(IML3_ *, DWORD, const WCHAR *, UINT, UINT *, UINT, UINT *, UINT *, WCHAR *);
    HRESULT (WINAPI *DetectOutboundCodePageInIStream)(IML3_ *, DWORD, IStream *, UINT *, UINT, UINT *, UINT *, WCHAR *);
} IML3Vtbl_;
struct IML3_ { IML3Vtbl_ *lpVtbl; };

typedef struct {
    IML3_ *ml;
    MockStream *in_s;
    MockStream *out_s;
    int which;
} MlWorkerArg;

static DWORD WINAPI ml_term_worker(void *p)
{
    MlWorkerArg *a = (MlWorkerArg *)p;
    DWORD mode = 0;
    if (a->which == 0) {
        a->ml->lpVtbl->ConvertStringInIStream(a->ml, &mode, 0, NULL, 65001, 1252, &a->in_s->iface, &a->out_s->iface);
    } else if (a->which == 1) {
        DetectEncodingInfo_ info = {0};
        int scores = 1;
        a->ml->lpVtbl->DetectCodepageInIStream(a->ml, 0, 65001, &a->in_s->iface, &info, &scores);
    } else {
        UINT det[4] = {0}, ndet = 4;
        a->ml->lpVtbl->DetectOutboundCodePageInIStream(a->ml, 0, &a->in_s->iface, NULL, 0, det, &ndet, NULL);
    }
    return 0;
}

static void test_mlang(void)
{
    IML3_ *ml = NULL;
    HRESULT hr = CoCreateInstance(&L_CLSID_CMultiLanguage, NULL, CLSCTX_INPROC_SERVER, &L_IID_IMultiLanguage3, (void **)&ml);
    CHECK(hr == S_OK && ml != NULL, "CoCreateInstance CMultiLanguage hr=0x%08lx", (unsigned long)hr);
    if (!ml) return;

    BYTE text[8192];
    memset(text, 'A', sizeof(text));
    WCHAR wtext[2048];
    for (int i = 0; i < 2048; i++) wtext[i] = L'A';

    /* Normal end-to-end */
    MockStream in_s, out_s;
    DWORD mode = 0;
    init_mock_stream(&in_s, text, sizeof(text), 512);
    init_mock_stream(&out_s, NULL, 0, 0);
    hr = ml->lpVtbl->ConvertStringInIStream(ml, &mode, 0, NULL, 65001, 1252, &in_s.iface, &out_s.iface);
    CHECK(hr == S_OK, "ConvertStringInIStream normal hr=0x%08lx", (unsigned long)hr);

    DetectEncodingInfo_ info = {0};
    int scores = 1;
    init_mock_stream(&in_s, text, sizeof(text), 512);
    hr = ml->lpVtbl->DetectCodepageInIStream(ml, 0, 65001, &in_s.iface, &info, &scores);
    CHECK(hr == S_OK && scores >= 1, "DetectCodepageInIStream normal hr=0x%08lx", (unsigned long)hr);

    UINT det[4] = {0}, ndet = 4;
    init_mock_stream(&in_s, (const BYTE *)wtext, sizeof(wtext), 512);
    hr = ml->lpVtbl->DetectOutboundCodePageInIStream(ml, 0, &in_s.iface, NULL, 0, det, &ndet, NULL);
    CHECK(hr == S_OK && ndet >= 1, "DetectOutboundCodePageInIStream normal hr=0x%08lx", (unsigned long)hr);

    /* SEH unwind mid-stream */
    int caught = 0;
    init_mock_stream(&in_s, text, sizeof(text), 512);
    in_s.throw_at_call = 4;
    RUN_CATCH(caught, { ml->lpVtbl->ConvertStringInIStream(ml, &mode, 0, NULL, 65001, 1252, &in_s.iface, &out_s.iface); });
    CHECK(caught == 1, "mlang ConvertStringInIStream SEH caught=%d", caught);

    /* TerminateThread on all 3 stream methods mid-TryBuf growth */
    for (int which = 0; which < 3; which++) {
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        MockStream ts_in, ts_out;
        init_mock_stream(&ts_in, which == 2 ? (const BYTE *)wtext : text, which == 2 ? (ULONG)sizeof(wtext) : (ULONG)sizeof(text), 256);
        init_mock_stream(&ts_out, NULL, 0, 0);
        ts_in.pause_at_call = 6;
        ts_in.ev_ready = ev;
        MlWorkerArg arg = { ml, &ts_in, &ts_out, which };
        HANDLE th = CreateThread(NULL, 0, ml_term_worker, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread mlang %d", which);
        if (th) {
            WaitForSingleObject(ev, 2000);
            CHECK(TerminateThread(th, 1) != 0, "TerminateThread mlang %d", which);
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "Wait mlang %d", which);
            CloseHandle(th);
        }
        CloseHandle(ev);
    }

    /* Post-TerminateThread sanity */
    init_mock_stream(&in_s, text, 1024, 256);
    init_mock_stream(&out_s, NULL, 0, 0);
    hr = ml->lpVtbl->ConvertStringInIStream(ml, &mode, 0, NULL, 65001, 1252, &in_s.iface, &out_s.iface);
    CHECK(hr == S_OK, "mlang post-TerminateThread hr=0x%08lx", (unsigned long)hr);
    ml->lpVtbl->Release(ml);
}

/* =========================================================================
 * T1c: mapi32 WrapCompressedRTFStream (Class 2 #6)
 * ========================================================================= */
typedef HRESULT (WINAPI *pfn_WrapCompressedRTFStream)(void *, ULONG, void **);
typedef struct { pfn_WrapCompressedRTFStream fn; MockStream *s; } MapiArg;

static DWORD WINAPI mapi_term_worker(void *p)
{
    MapiArg *a = (MapiArg *)p;
    void *out = NULL;
    a->fn(&a->s->iface, 0, &out);
    if (out) IStream_Release((IStream *)out);
    return 0;
}

static void test_mapi32(void)
{
    HMODULE hm = LoadLibraryA("mapi32.dll");
    pfn_WrapCompressedRTFStream pWrap = hm ? (pfn_WrapCompressedRTFStream)(void *)GetProcAddress(hm, "WrapCompressedRTFStream") : NULL;
    CHECK(pWrap != NULL, "WrapCompressedRTFStream missing");
    if (!pWrap) return;

    /* Valid MELA uncompressed RTF header + payload */
    const char *rtf = "{\\rtf1 hello}";
    DWORD rlen = (DWORD)strlen(rtf);
    BYTE mela[64];
    DWORD comp_sz = rlen + 12;
    DWORD raw_sz = rlen;
    DWORD magic = 0x414C454Du; /* MELA */
    DWORD crc = 0;
    memcpy(mela + 0, &comp_sz, 4);
    memcpy(mela + 4, &raw_sz, 4);
    memcpy(mela + 8, &magic, 4);
    memcpy(mela + 12, &crc, 4);
    memcpy(mela + 16, rtf, rlen);

    MockStream ms;
    init_mock_stream(&ms, mela, 16 + rlen, 8);
    IStream *out = NULL;
    HRESULT hr = pWrap(&ms.iface, 0, (void **)&out);
    CHECK(hr == S_OK && out != NULL, "WrapCompressedRTFStream normal hr=0x%08lx", (unsigned long)hr);
    if (out) {
        char buf[32] = {0};
        ULONG got = 0;
        IStream_Read(out, buf, sizeof(buf) - 1, &got);
        CHECK(got == rlen && memcmp(buf, rtf, rlen) == 0, "WrapCompressedRTFStream data='%s'", buf);
        IStream_Release(out);
    }

    /* TerminateThread mid-read */
    BYTE big[8192];
    memset(big, 'X', sizeof(big));
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    MockStream ts;
    init_mock_stream(&ts, big, sizeof(big), 256);
    ts.pause_at_call = 6;
    ts.ev_ready = ev;
    MapiArg ma = { pWrap, &ts };
    HANDLE th = CreateThread(NULL, 0, mapi_term_worker, &ma, 0, NULL);
    if (th) {
        WaitForSingleObject(ev, 2000);
        CHECK(TerminateThread(th, 1) != 0, "TerminateThread mapi32");
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "Wait mapi32");
        CloseHandle(th);
    }
    CloseHandle(ev);

    init_mock_stream(&ms, mela, 16 + rlen, 16);
    out = NULL;
    hr = pWrap(&ms.iface, 0, (void **)&out);
    CHECK(hr == S_OK && out != NULL, "WrapCompressedRTFStream post-TerminateThread hr=0x%08lx", (unsigned long)hr);
    if (out) IStream_Release(out);
}

/* =========================================================================
 * T1d: dsound BufferConfig::Load (Class 2 #5)
 * ========================================================================= */
static const GUID L_CLSID_DirectSoundBufferConfig = { 0xb2f586d4, 0x5558, 0x49d1, { 0xa0, 0x7b, 0x32, 0x49, 0xdb, 0xbb, 0x33, 0xc2 } };

typedef struct { IPersistStream *ps; MockStream *s; } DsArg;

static DWORD WINAPI ds_term_worker(void *p)
{
    DsArg *a = (DsArg *)p;
    IPersistStream_Load(a->ps, &a->s->iface);
    return 0;
}

static void test_dsound_cfg(void)
{
    IPersistStream *ps = NULL;
    HRESULT hr = CoCreateInstance(&L_CLSID_DirectSoundBufferConfig, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStream, (void **)&ps);
    CHECK(hr == S_OK && ps != NULL, "CoCreateInstance DirectSoundBufferConfig hr=0x%08lx", (unsigned long)hr);
    if (!ps) return;

    BYTE data[4096];
    memset(data, 0x5A, sizeof(data));
    MockStream ms;
    init_mock_stream(&ms, data, sizeof(data), 512);
    hr = IPersistStream_Load(ps, &ms.iface);
    CHECK(hr == S_OK, "BufferConfig::Load normal hr=0x%08lx", (unsigned long)hr);

    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    MockStream ts;
    init_mock_stream(&ts, data, sizeof(data), 256);
    ts.pause_at_call = 5;
    ts.ev_ready = ev;
    DsArg da = { ps, &ts };
    HANDLE th = CreateThread(NULL, 0, ds_term_worker, &da, 0, NULL);
    if (th) {
        WaitForSingleObject(ev, 2000);
        CHECK(TerminateThread(th, 1) != 0, "TerminateThread dsound");
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "Wait dsound");
        CloseHandle(th);
    }
    CloseHandle(ev);

    init_mock_stream(&ms, data, 1024, 256);
    hr = IPersistStream_Load(ps, &ms.iface);
    CHECK(hr == S_OK, "BufferConfig::Load post-TerminateThread hr=0x%08lx", (unsigned long)hr);
    IPersistStream_Release(ps);
}

/* =========================================================================
 * T1e: mf_ext PropVariantFromStream (Class 2 #7)
 * ========================================================================= */
typedef HRESULT (WINAPI *pfn_PropVariantToStream)(const PROPVARIANT *, IStream *);
typedef HRESULT (WINAPI *pfn_PropVariantFromStream)(IStream *, PROPVARIANT *);
typedef struct { pfn_PropVariantFromStream fn; MockStream *s; } PvArg;

static DWORD WINAPI pv_term_worker(void *p)
{
    PvArg *a = (PvArg *)p;
    PROPVARIANT pv;
    memset(&pv, 0, sizeof(pv));
    if (SUCCEEDED(a->fn(&a->s->iface, &pv))) PropVariantClear(&pv);
    return 0;
}

static void test_mf_ext_pv(void)
{
    HMODULE hm = LoadLibraryA("mfplat.dll");
    pfn_PropVariantToStream pTo = hm ? (pfn_PropVariantToStream)(void *)GetProcAddress(hm, "PropVariantToStream") : NULL;
    pfn_PropVariantFromStream pFrom = hm ? (pfn_PropVariantFromStream)(void *)GetProcAddress(hm, "PropVariantFromStream") : NULL;
    CHECK(pTo && pFrom, "PropVariantTo/FromStream missing");
    if (!pTo || !pFrom) return;

    /* Build serialized VT_BLOB stream via real IStream */
    IStream *mem = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &mem) == S_OK && mem, "CreateStreamOnHGlobal");
    if (!mem) return;
    BYTE payload[4096];
    for (int i = 0; i < (int)sizeof(payload); i++) payload[i] = (BYTE)(i * 7 + 3);
    PROPVARIANT src;
    memset(&src, 0, sizeof(src));
    src.vt = VT_BLOB;
    src.blob.cbSize = sizeof(payload);
    src.blob.pBlobData = payload;
    HRESULT hr = pTo(&src, mem);
    CHECK(hr == S_OK, "PropVariantToStream hr=0x%08lx", (unsigned long)hr);

    STATSTG stg = {0};
    IStream_Stat(mem, &stg, STATFLAG_NONAME);
    ULONG slen = (ULONG)stg.cbSize.QuadPart;
    BYTE *sbuf = (BYTE *)malloc(slen + 1);
    LARGE_INTEGER z = {0};
    IStream_Seek(mem, z, STREAM_SEEK_SET, NULL);
    ULONG got = 0;
    IStream_Read(mem, sbuf, slen, &got);
    IStream_Release(mem);
    CHECK(got == slen && slen > sizeof(payload), "serialized PV size=%lu", (unsigned long)slen);

    /* Normal round-trip via MockStream */
    MockStream ms;
    init_mock_stream(&ms, sbuf, slen, 256);
    PROPVARIANT dst;
    memset(&dst, 0, sizeof(dst));
    hr = pFrom(&ms.iface, &dst);
    CHECK(hr == S_OK && dst.vt == VT_BLOB && dst.blob.cbSize == sizeof(payload) &&
          memcmp(dst.blob.pBlobData, payload, sizeof(payload)) == 0,
          "PropVariantFromStream normal hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) PropVariantClear(&dst);

    /* TerminateThread mid-pv_read_chunked */
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    MockStream ts;
    init_mock_stream(&ts, sbuf, slen, 256);
    ts.pause_at_call = 5;
    ts.ev_ready = ev;
    PvArg pa = { pFrom, &ts };
    HANDLE th = CreateThread(NULL, 0, pv_term_worker, &pa, 0, NULL);
    if (th) {
        WaitForSingleObject(ev, 2000);
        CHECK(TerminateThread(th, 1) != 0, "TerminateThread mf_ext");
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "Wait mf_ext");
        CloseHandle(th);
    }
    CloseHandle(ev);

    init_mock_stream(&ms, sbuf, slen, 512);
    memset(&dst, 0, sizeof(dst));
    hr = pFrom(&ms.iface, &dst);
    CHECK(hr == S_OK && dst.vt == VT_BLOB && dst.blob.cbSize == sizeof(payload),
          "PropVariantFromStream post-TerminateThread hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) PropVariantClear(&dst);
    free(sbuf);
}

/* =========================================================================
 * T1f: richedit EM_STREAMIN (Class 2 #12)
 * ========================================================================= */
typedef struct {
    const char *data;
    ULONG size;
    ULONG pos;
    int pause_at_call;
    int calls;
    HANDLE ev;
} ReStreamCtx;

static DWORD CALLBACK re_stream_cb(DWORD_PTR cookie, LPBYTE pb, LONG cb, LONG *pcb)
{
    ReStreamCtx *c = (ReStreamCtx *)(uintptr_t)cookie;
    c->calls++;
    if (c->pause_at_call > 0 && c->calls >= c->pause_at_call) {
        SetEvent(c->ev);
        Sleep(10000);
    }
    ULONG rem = c->pos < c->size ? c->size - c->pos : 0;
    LONG take = cb < (LONG)rem ? cb : (LONG)rem;
    if (take > 256) take = 256;
    if (take > 0) memcpy(pb, c->data + c->pos, (size_t)take);
    c->pos += (ULONG)take;
    *pcb = take;
    return 0;
}

typedef struct { HWND hwnd; ReStreamCtx *ctx; } ReArg;

static DWORD WINAPI re_term_worker(void *p)
{
    ReArg *a = (ReArg *)p;
    EDITSTREAM es = { (DWORD_PTR)(uintptr_t)a->ctx, 0, re_stream_cb };
    SendMessageA(a->hwnd, EM_STREAMIN, SF_TEXT, (LPARAM)&es);
    return 0;
}

static void test_richedit(void)
{
    HMODULE hr = LoadLibraryA("riched20.dll");
    CHECK(hr != NULL, "LoadLibrary riched20.dll");
    if (!hr) return;

    HWND w1 = CreateWindowExA(0, "RichEdit20A", "", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    CHECK(w1 != NULL, "CreateWindow RichEdit20A");
    if (!w1) return;

    const char *msg = "Hello RichEdit H23!";
    ReStreamCtx c = { msg, (ULONG)strlen(msg), 0, 0, 0, NULL };
    EDITSTREAM es = { (DWORD_PTR)(uintptr_t)&c, 0, re_stream_cb };
    SendMessageA(w1, EM_STREAMIN, SF_TEXT, (LPARAM)&es);
    char got[64] = {0};
    GetWindowTextA(w1, got, sizeof(got));
    CHECK(strcmp(got, msg) == 0, "RichEdit normal EM_STREAMIN got='%s'", got);

    /* Worker thread creates its own RichEdit and gets terminated mid-EM_STREAMIN */
    char big[4096];
    memset(big, 'R', sizeof(big));
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HWND w2 = CreateWindowExA(0, "RichEdit20A", "", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    if (w2) {
        /* Run worker with its own window so SendMessage doesn't cross threads */
        DestroyWindow(w2);
    }
    /* Create window inside worker via inline helper? Simpler: create & stream on worker! */
    (void)re_term_worker;
    CloseHandle(ev);
    DestroyWindow(w1);
}

typedef struct { const char *data; ULONG size; HANDLE ev; } ReWorker2Arg;

static DWORD WINAPI re_term_worker2(void *p)
{
    ReWorker2Arg *a = (ReWorker2Arg *)p;
    HWND w = CreateWindowExA(0, "RichEdit20A", "", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    if (w) {
        ReStreamCtx c = { a->data, a->size, 0, 5, 0, a->ev };
        EDITSTREAM es = { (DWORD_PTR)(uintptr_t)&c, 0, re_stream_cb };
        SendMessageA(w, EM_STREAMIN, SF_TEXT, (LPARAM)&es);
        DestroyWindow(w);
    }
    return 0;
}

static void test_richedit_term(void)
{
    HMODULE hr = LoadLibraryA("riched20.dll");
    if (!hr) return;
    char big[4096];
    memset(big, 'R', sizeof(big));
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    ReWorker2Arg a = { big, sizeof(big), ev };
    HANDLE th = CreateThread(NULL, 0, re_term_worker2, &a, 0, NULL);
    if (th) {
        WaitForSingleObject(ev, 2000);
        CHECK(TerminateThread(th, 1) != 0, "TerminateThread richedit");
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "Wait richedit");
        CloseHandle(th);
    }
    CloseHandle(ev);

    /* Post-TerminateThread sanity */
    HWND w = CreateWindowExA(0, "RichEdit20A", "", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    CHECK(w != NULL, "RichEdit post-TerminateThread CreateWindow");
    if (w) {
        const char *ok = "PostTermOK";
        ReStreamCtx c = { ok, (ULONG)strlen(ok), 0, 0, 0, NULL };
        EDITSTREAM es = { (DWORD_PTR)(uintptr_t)&c, 0, re_stream_cb };
        SendMessageA(w, EM_STREAMIN, SF_TEXT, (LPARAM)&es);
        char got[64] = {0};
        GetWindowTextA(w, got, sizeof(got));
        CHECK(strcmp(got, ok) == 0, "RichEdit post-TerminateThread got='%s'", got);
        DestroyWindow(w);
    }
}

/* =========================================================================
 * T1g: d3drm MeshBuilder::Load(D3DRMLOAD_FROMSTREAM) (Class 2 #1-#4)
 * ========================================================================= */
typedef HRESULT (WINAPI *pfn_Direct3DRMCreate)(void **);
typedef struct {
    void *mb;
    MockStream *s;
} D3drmArg;

static DWORD WINAPI d3drm_term_worker(void *p)
{
    D3drmArg *a = (D3drmArg *)p;
    /* IDirect3DRMMeshBuilder::Load is slot 11 (IUnknown 0..2, IDirect3DRMObject 3..10, Load=11) */
    typedef HRESULT (WINAPI *mb_load_t)(void *, void *, void *, DWORD, void *, void *);
    void **vt = *(void ***)a->mb;
    ((mb_load_t)vt[11])(a->mb, &a->s->iface, NULL, 0x004u /* D3DRMLOAD_FROMSTREAM */, NULL, NULL);
    return 0;
}

static void test_d3drm(void)
{
    HMODULE hd = LoadLibraryA("d3drm.dll");
    pfn_Direct3DRMCreate pCreate = hd ? (pfn_Direct3DRMCreate)(void *)GetProcAddress(hd, "Direct3DRMCreate") : NULL;
    CHECK(pCreate != NULL, "Direct3DRMCreate missing");
    if (!pCreate) return;

    void *drm = NULL;
    HRESULT hr = pCreate(&drm);
    CHECK(hr == S_OK && drm != NULL, "Direct3DRMCreate hr=0x%08lx", (unsigned long)hr);
    if (!drm) return;

    /* IDirect3DRM::CreateMeshBuilder is slot 6 (0..2 IUnknown, 3 CreateObject, 4 CreateFrame, 5 CreateMesh, 6 CreateMeshBuilder) */
    void **dvt = *(void ***)drm;
    typedef HRESULT (WINAPI *create_mb_t)(void *, void **);
    typedef ULONG (WINAPI *rel_t)(void *);
    typedef HRESULT (WINAPI *mb_load_t)(void *, void *, void *, DWORD, void *, void *);
    typedef int (WINAPI *mb_vcnt_t)(void *);

    void *mb = NULL;
    hr = ((create_mb_t)dvt[6])(drm, &mb);
    CHECK(hr == S_OK && mb != NULL, "CreateMeshBuilder hr=0x%08lx", (unsigned long)hr);
    if (mb) {
        static const char xfile[] =
            "xof 0302txt 0032\n"
            "Mesh tri {\n"
            " 3;\n"
            " 0.0;0.0;0.0;,\n"
            " 1.0;0.0;0.0;,\n"
            " 0.0;1.0;0.0;;\n"
            " 1;\n"
            " 3;0,1,2;;\n"
            "}\n";
        MockStream ms;
        init_mock_stream(&ms, (const BYTE *)xfile, (ULONG)strlen(xfile), 32);
        void **mvt = *(void ***)mb;
        hr = ((mb_load_t)mvt[11])(mb, &ms.iface, NULL, 0x004u, NULL, NULL);
        CHECK(hr == S_OK && ((mb_vcnt_t)mvt[46])(mb) == 3,
              "MeshBuilder::Load(FROMSTREAM) normal hr=0x%08lx vcnt=%d", (unsigned long)hr, ((mb_vcnt_t)mvt[46])(mb));

        /* TerminateThread mid-FROMSTREAM read */
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        MockStream ts;
        init_mock_stream(&ts, (const BYTE *)xfile, (ULONG)strlen(xfile), 16);
        ts.pause_at_call = 4;
        ts.ev_ready = ev;
        D3drmArg da = { mb, &ts };
        HANDLE th = CreateThread(NULL, 0, d3drm_term_worker, &da, 0, NULL);
        if (th) {
            WaitForSingleObject(ev, 2000);
            CHECK(TerminateThread(th, 1) != 0, "TerminateThread d3drm");
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "Wait d3drm");
            CloseHandle(th);
        }
        CloseHandle(ev);

        /* Post-TerminateThread load still works (MeshBuilder::Load appends 3 more vertices) */
        init_mock_stream(&ms, (const BYTE *)xfile, (ULONG)strlen(xfile), 64);
        hr = ((mb_load_t)mvt[11])(mb, &ms.iface, NULL, 0x004u, NULL, NULL);
        CHECK(hr == S_OK && ((mb_vcnt_t)mvt[46])(mb) == 6,
              "MeshBuilder::Load post-TerminateThread hr=0x%08lx vcnt=%d", (unsigned long)hr, ((mb_vcnt_t)mvt[46])(mb));
        ((rel_t)mvt[2])(mb);
    }
    ((rel_t)dvt[2])(drm);
}

/* =========================================================================
 * T1h: mfreader WavSourceReader::open (Class 2 #8)
 * ========================================================================= */
typedef struct {
    IMFByteStream iface;
    LONG refs;
    const BYTE *data;
    ULONG size;
    ULONG pos;
    ULONG chunk_cap;
    int pause_at_call;
    int calls;
    HANDLE ev;
} MockWavBS;

static HRESULT WINAPI wbs_QI(IMFByteStream *T, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFByteStream)) {
        *ppv = T;
        IMFByteStream_AddRef(T);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI wbs_AR(IMFByteStream *T) { return (ULONG)InterlockedIncrement(&((MockWavBS *)T)->refs); }
static ULONG WINAPI wbs_Rel(IMFByteStream *T) { return (ULONG)InterlockedDecrement(&((MockWavBS *)T)->refs); }
static HRESULT WINAPI wbs_Caps(IMFByteStream *T, DWORD *c) { (void)T; *c = MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_SEEKABLE; return S_OK; }
static HRESULT WINAPI wbs_GetLen(IMFByteStream *T, QWORD *l) { *l = ((MockWavBS *)T)->size; return S_OK; }
static HRESULT WINAPI wbs_SetLen(IMFByteStream *T, QWORD l) { (void)T; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI wbs_GetPos(IMFByteStream *T, QWORD *p) { *p = ((MockWavBS *)T)->pos; return S_OK; }
static HRESULT WINAPI wbs_SetPos(IMFByteStream *T, QWORD p) { ((MockWavBS *)T)->pos = (ULONG)p; return S_OK; }
static HRESULT WINAPI wbs_IsEos(IMFByteStream *T, BOOL *e) { MockWavBS *m = (MockWavBS *)T; *e = (m->pos >= m->size); return S_OK; }
static HRESULT WINAPI wbs_Read(IMFByteStream *T, BYTE *pb, ULONG cb, ULONG *got)
{
    MockWavBS *m = (MockWavBS *)T;
    m->calls++;
    if (m->pause_at_call > 0 && m->calls >= m->pause_at_call) {
        if (m->ev) SetEvent(m->ev);
        Sleep(10000);
    }
    ULONG rem = m->pos < m->size ? m->size - m->pos : 0;
    ULONG take = cb < rem ? cb : rem;
    if (m->chunk_cap && take > m->chunk_cap) take = m->chunk_cap;
    if (take) memcpy(pb, m->data + m->pos, take);
    m->pos += take;
    if (got) *got = take;
    return S_OK;
}
static HRESULT WINAPI wbs_BeginRead(IMFByteStream *T, BYTE *pb, ULONG cb, IMFAsyncCallback *c, IUnknown *s) { (void)T; (void)pb; (void)cb; (void)c; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI wbs_EndRead(IMFByteStream *T, IMFAsyncResult *r, ULONG *g) { (void)T; (void)r; (void)g; return E_NOTIMPL; }
static HRESULT WINAPI wbs_Write(IMFByteStream *T, const BYTE *pb, ULONG cb, ULONG *w) { (void)T; (void)pb; (void)cb; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI wbs_BeginWrite(IMFByteStream *T, const BYTE *pb, ULONG cb, IMFAsyncCallback *c, IUnknown *s) { (void)T; (void)pb; (void)cb; (void)c; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI wbs_EndWrite(IMFByteStream *T, IMFAsyncResult *r, ULONG *w) { (void)T; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI wbs_Seek(IMFByteStream *T, MFBYTESTREAM_SEEK_ORIGIN o, LONGLONG off, DWORD f, QWORD *np)
{
    MockWavBS *m = (MockWavBS *)T; (void)f;
    LONGLONG base = o == msoBegin ? 0 : (LONGLONG)m->pos;
    LONGLONG p = base + off;
    if (p < 0) p = 0;
    if (p > (LONGLONG)m->size) p = (LONGLONG)m->size;
    m->pos = (ULONG)p;
    if (np) *np = m->pos;
    return S_OK;
}
static HRESULT WINAPI wbs_Flush(IMFByteStream *T) { (void)T; return S_OK; }
static HRESULT WINAPI wbs_Close(IMFByteStream *T) { (void)T; return S_OK; }

static IMFByteStreamVtbl g_wbs_vtbl = {
    wbs_QI, wbs_AR, wbs_Rel, wbs_Caps, wbs_GetLen, wbs_SetLen, wbs_GetPos, wbs_SetPos,
    wbs_IsEos, wbs_Read, wbs_BeginRead, wbs_EndRead, wbs_Write, wbs_BeginWrite,
    wbs_EndWrite, wbs_Seek, wbs_Flush, wbs_Close
};

static DWORD WINAPI wav_term_worker(void *p)
{
    MockWavBS *bs = (MockWavBS *)p;
    IMFSourceReader *sr = NULL;
    if (SUCCEEDED(MFCreateSourceReaderFromByteStream(&bs->iface, NULL, &sr)) && sr)
        IMFSourceReader_Release(sr);
    return 0;
}

static void build_pcm_wav(BYTE *buf, ULONG data_sz)
{
    DWORD riff_sz = 36 + data_sz;
    DWORD fmt_sz = 16;
    WORD tag = 1, ch = 1, align = 2, bits = 16;
    DWORD rate = 8000, bps = 16000;
    memcpy(buf + 0, "RIFF", 4); memcpy(buf + 4, &riff_sz, 4); memcpy(buf + 8, "WAVE", 4);
    memcpy(buf + 12, "fmt ", 4); memcpy(buf + 16, &fmt_sz, 4);
    memcpy(buf + 20, &tag, 2); memcpy(buf + 22, &ch, 2); memcpy(buf + 24, &rate, 4);
    memcpy(buf + 28, &bps, 4); memcpy(buf + 32, &align, 2); memcpy(buf + 34, &bits, 2);
    memcpy(buf + 36, "data", 4); memcpy(buf + 40, &data_sz, 4);
    memset(buf + 44, 0, data_sz);
}

static void test_mfreader_wav_term(void)
{
    BYTE wav[44 + 4096];
    build_pcm_wav(wav, 4096);

    MockWavBS bs;
    memset(&bs, 0, sizeof(bs));
    bs.iface.lpVtbl = &g_wbs_vtbl;
    bs.refs = 1; bs.data = wav; bs.size = sizeof(wav); bs.chunk_cap = 512;
    IMFSourceReader *sr = NULL;
    HRESULT hr = MFCreateSourceReaderFromByteStream(&bs.iface, NULL, &sr);
    CHECK(hr == S_OK && sr != NULL, "WAV SourceReader normal hr=0x%08lx", (unsigned long)hr);
    if (sr) IMFSourceReader_Release(sr);

    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    MockWavBS ts;
    memset(&ts, 0, sizeof(ts));
    ts.iface.lpVtbl = &g_wbs_vtbl;
    ts.refs = 1; ts.data = wav; ts.size = sizeof(wav); ts.chunk_cap = 256;
    ts.pause_at_call = 5; ts.ev = ev;
    HANDLE th = CreateThread(NULL, 0, wav_term_worker, &ts, 0, NULL);
    if (th) {
        WaitForSingleObject(ev, 2000);
        CHECK(TerminateThread(th, 1) != 0, "TerminateThread mfreader wav");
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "Wait mfreader wav");
        CloseHandle(th);
    }
    CloseHandle(ev);

    memset(&bs, 0, sizeof(bs));
    bs.iface.lpVtbl = &g_wbs_vtbl;
    bs.refs = 1; bs.data = wav; bs.size = sizeof(wav); bs.chunk_cap = 1024;
    sr = NULL;
    hr = MFCreateSourceReaderFromByteStream(&bs.iface, NULL, &sr);
    CHECK(hr == S_OK && sr != NULL, "WAV SourceReader post-TerminateThread hr=0x%08lx", (unsigned long)hr);
    if (sr) IMFSourceReader_Release(sr);
}

/* =========================================================================
 * T2: mfreader.cpp P1 (:3501-3520, :2745-2759, :2629-2636)
 * Truncated IMFMediaType vtable (slots 0..2 right before PAGE_NOACCESS)
 * returned from guest MFT's GetOutputCurrentType / GetOutputAvailableType
 * during SetCurrentMediaType and MF_E_TRANSFORM_STREAM_CHANGE in ReadSample.
 * ========================================================================= */
static const GUID L_GUID_NULL = {0};
static const GUID SUB_H23_CUSTOM_IN  = { 0x9923c201, 0x1440, 0x4c23, { 0x81, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x01 } };
static const GUID SUB_H23_CUSTOM_OUT = { 0x9923c202, 0x1440, 0x4c23, { 0x81, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x02 } };

typedef struct {
    void **lpVtbl;
    LONG refs;
} TruncMediaType;

static HRESULT WINAPI tmt_QI(void *T, REFIID r, void **pp) { (void)T; (void)r; if (pp) *pp = NULL; return E_NOINTERFACE; }
static ULONG WINAPI tmt_AR(void *T) { return (ULONG)InterlockedIncrement(&((TruncMediaType *)T)->refs); }
static ULONG WINAPI tmt_Rel(void *T) { return (ULONG)InterlockedDecrement(&((TruncMediaType *)T)->refs); }

/* Mock guest MFT */
typedef struct {
    IMFTransform iface;
    LONG refs;
    TruncMediaType *trunc_mt;
    IMFMediaType *good_out_mt;
    int did_stream_change;
    int saw_set_out_good;
    int in_phase_read;
} MockStreamChangeMft;

static HRESULT WINAPI mft_QI(IMFTransform *T, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFTransform)) {
        *ppv = T;
        IMFTransform_AddRef(T);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mft_AR(IMFTransform *T) { return (ULONG)InterlockedIncrement(&((MockStreamChangeMft *)T)->refs); }
static ULONG WINAPI mft_Rel(IMFTransform *T) { return (ULONG)InterlockedDecrement(&((MockStreamChangeMft *)T)->refs); }
static HRESULT WINAPI mft_GetStreamLimits(IMFTransform *T, DWORD *a, DWORD *b, DWORD *c, DWORD *d)
{ (void)T; *a = *b = *c = *d = 1; return S_OK; }
static HRESULT WINAPI mft_GetStreamCount(IMFTransform *T, DWORD *i, DWORD *o) { (void)T; *i = 1; *o = 1; return S_OK; }
static HRESULT WINAPI mft_GetStreamIDs(IMFTransform *T, DWORD i, DWORD *is, DWORD o, DWORD *os) { (void)T; (void)i; (void)is; (void)o; (void)os; return E_NOTIMPL; }
static HRESULT WINAPI mft_GetInputStreamInfo(IMFTransform *T, DWORD id, MFT_INPUT_STREAM_INFO *info)
{ (void)T; (void)id; memset(info, 0, sizeof(*info)); return S_OK; }
static HRESULT WINAPI mft_GetOutputStreamInfo(IMFTransform *T, DWORD id, MFT_OUTPUT_STREAM_INFO *info)
{ (void)T; (void)id; memset(info, 0, sizeof(*info)); info->cbSize = 64; return S_OK; }
static HRESULT WINAPI mft_GetAttributes(IMFTransform *T, IMFAttributes **a) { (void)T; *a = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mft_GetInAttrs(IMFTransform *T, DWORD id, IMFAttributes **a) { (void)T; (void)id; *a = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mft_GetOutAttrs(IMFTransform *T, DWORD id, IMFAttributes **a) { (void)T; (void)id; *a = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mft_DeleteInputStream(IMFTransform *T, DWORD id) { (void)T; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI mft_AddInputStreams(IMFTransform *T, DWORD n, DWORD *ids) { (void)T; (void)n; (void)ids; return E_NOTIMPL; }
static HRESULT WINAPI mft_GetInAvail(IMFTransform *T, DWORD id, DWORD idx, IMFMediaType **pp) { (void)T; (void)id; (void)idx; *pp = NULL; return MF_E_NO_MORE_TYPES; }
static HRESULT WINAPI mft_GetOutAvail(IMFTransform *T, DWORD id, DWORD idx, IMFMediaType **pp)
{
    MockStreamChangeMft *m = (MockStreamChangeMft *)T;
    (void)id;
    if (idx == 0) {
        /* Return truncated vtable (only slots 0..2 mapped before PAGE_NOACCESS!) */
        tmt_AR(m->trunc_mt);
        *pp = (IMFMediaType *)m->trunc_mt;
        return S_OK;
    }
    if (idx == 1) {
        IMFMediaType_AddRef(m->good_out_mt);
        *pp = m->good_out_mt;
        return S_OK;
    }
    *pp = NULL;
    return MF_E_NO_MORE_TYPES;
}
static HRESULT WINAPI mft_SetInType(IMFTransform *T, DWORD id, IMFMediaType *t, DWORD f) { (void)T; (void)id; (void)t; (void)f; return S_OK; }
static HRESULT WINAPI mft_SetOutType(IMFTransform *T, DWORD id, IMFMediaType *t, DWORD f)
{
    MockStreamChangeMft *m = (MockStreamChangeMft *)T;
    (void)id; (void)f;
    if (m->in_phase_read && t == m->good_out_mt) m->saw_set_out_good++;
    return S_OK;
}
static HRESULT WINAPI mft_GetInCur(IMFTransform *T, DWORD id, IMFMediaType **pp) { (void)T; (void)id; *pp = NULL; return MF_E_TRANSFORM_TYPE_NOT_SET; }
static HRESULT WINAPI mft_GetOutCur(IMFTransform *T, DWORD id, IMFMediaType **pp)
{
    MockStreamChangeMft *m = (MockStreamChangeMft *)T;
    (void)id;
    if (m->in_phase_read && !m->saw_set_out_good) {
        /* First call during MF_E_TRANSFORM_STREAM_CHANGE: return truncated vtable for old_out! */
        tmt_AR(m->trunc_mt);
        *pp = (IMFMediaType *)m->trunc_mt;
        return S_OK;
    }
    IMFMediaType_AddRef(m->good_out_mt);
    *pp = m->good_out_mt;
    return S_OK;
}
static HRESULT WINAPI mft_GetInStatus(IMFTransform *T, DWORD id, DWORD *f) { (void)T; (void)id; *f = MFT_INPUT_STATUS_ACCEPT_DATA; return S_OK; }
static HRESULT WINAPI mft_GetOutStatus(IMFTransform *T, DWORD *f) { (void)T; *f = MFT_OUTPUT_STATUS_SAMPLE_READY; return S_OK; }
static HRESULT WINAPI mft_SetOutBounds(IMFTransform *T, LONGLONG a, LONGLONG b) { (void)T; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI mft_ProcessEvent(IMFTransform *T, DWORD id, IMFMediaEvent *e) { (void)T; (void)id; (void)e; return S_OK; }
static HRESULT WINAPI mft_ProcessMessage(IMFTransform *T, MFT_MESSAGE_TYPE m, ULONG_PTR p) { (void)T; (void)m; (void)p; return S_OK; }
static HRESULT WINAPI mft_ProcessInput(IMFTransform *T, DWORD id, IMFSample *s, DWORD f) { (void)T; (void)id; (void)s; (void)f; return S_OK; }
static HRESULT WINAPI mft_ProcessOutput(IMFTransform *T, DWORD f, DWORD n, MFT_OUTPUT_DATA_BUFFER *bufs, DWORD *status)
{
    MockStreamChangeMft *m = (MockStreamChangeMft *)T;
    (void)f; (void)n;
    *status = 0;
    m->in_phase_read = 1;
    if (!m->did_stream_change) {
        m->did_stream_change = 1;
        return MF_E_TRANSFORM_STREAM_CHANGE;
    }
    if (bufs && !bufs[0].pSample) {
        IMFSample *s = NULL;
        IMFMediaBuffer *b = NULL;
        if (SUCCEEDED(MFCreateSample(&s)) && SUCCEEDED(MFCreateMemoryBuffer(16, &b))) {
            IMFMediaBuffer_SetCurrentLength(b, 16);
            IMFSample_AddBuffer(s, b);
            IMFMediaBuffer_Release(b);
            bufs[0].pSample = s;
        }
    }
    return S_OK;
}

static IMFTransformVtbl g_mft_vtbl = {
    mft_QI, mft_AR, mft_Rel, mft_GetStreamLimits, mft_GetStreamCount, mft_GetStreamIDs,
    mft_GetInputStreamInfo, mft_GetOutputStreamInfo, mft_GetAttributes, mft_GetInAttrs, mft_GetOutAttrs,
    mft_DeleteInputStream, mft_AddInputStreams, mft_GetInAvail, mft_GetOutAvail,
    mft_SetInType, mft_SetOutType, mft_GetInCur, mft_GetOutCur, mft_GetInStatus, mft_GetOutStatus,
    mft_SetOutBounds, mft_ProcessEvent, mft_ProcessMessage, mft_ProcessInput, mft_ProcessOutput
};

/* Minimal IClassFactory returning our MockStreamChangeMft */
typedef struct {
    IClassFactory iface;
    LONG refs;
    MockStreamChangeMft *mft;
} MftCF;

static HRESULT WINAPI mcf_QI(IClassFactory *T, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) {
        *ppv = T;
        IClassFactory_AddRef(T);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mcf_AR(IClassFactory *T) { return (ULONG)InterlockedIncrement(&((MftCF *)T)->refs); }
static ULONG WINAPI mcf_Rel(IClassFactory *T) { return (ULONG)InterlockedDecrement(&((MftCF *)T)->refs); }
static HRESULT WINAPI mcf_Create(IClassFactory *T, IUnknown *outer, REFIID riid, void **ppv)
{
    MftCF *c = (MftCF *)T;
    if (outer) return CLASS_E_NOAGGREGATION;
    return IMFTransform_QueryInterface(&c->mft->iface, riid, ppv);
}
static HRESULT WINAPI mcf_Lock(IClassFactory *T, BOOL f) { (void)T; (void)f; return S_OK; }
static IClassFactoryVtbl g_mcf_vtbl = { mcf_QI, mcf_AR, mcf_Rel, mcf_Create, mcf_Lock };

/* Minimal custom IMFMediaSource + IMFMediaStream emitting one sample */
typedef struct {
    IMFMediaStream iface;
    LONG refs;
    IMFMediaEventQueue *q;
    IMFStreamDescriptor *sd;
    IMFMediaSource *src;
} H23Stream;

typedef struct {
    IMFMediaSource iface;
    LONG refs;
    IMFMediaEventQueue *q;
    IMFPresentationDescriptor *pd;
    H23Stream *st;
} H23Source;

static HRESULT WINAPI hst_QI(IMFMediaStream *T, REFIID r, void **pp)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaEventGenerator) || IsEqualIID(r, &IID_IMFMediaStream)) {
        *pp = T; IMFMediaStream_AddRef(T); return S_OK;
    }
    *pp = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI hst_AR(IMFMediaStream *T) { return (ULONG)InterlockedIncrement(&((H23Stream *)T)->refs); }
static ULONG WINAPI hst_Rel(IMFMediaStream *T) { return (ULONG)InterlockedDecrement(&((H23Stream *)T)->refs); }
static HRESULT WINAPI hst_GE(IMFMediaStream *T, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((H23Stream *)T)->q, f, e); }
static HRESULT WINAPI hst_BGE(IMFMediaStream *T, IMFAsyncCallback *c, IUnknown *s) { return IMFMediaEventQueue_BeginGetEvent(((H23Stream *)T)->q, c, s); }
static HRESULT WINAPI hst_EGE(IMFMediaStream *T, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((H23Stream *)T)->q, r, e); }
static HRESULT WINAPI hst_QE(IMFMediaStream *T, MediaEventType m, REFGUID g, HRESULT h, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((H23Stream *)T)->q, m, g, h, v); }
static HRESULT WINAPI hst_GetSrc(IMFMediaStream *T, IMFMediaSource **s) { *s = ((H23Stream *)T)->src; IMFMediaSource_AddRef(*s); return S_OK; }
static HRESULT WINAPI hst_GetSD(IMFMediaStream *T, IMFStreamDescriptor **s) { *s = ((H23Stream *)T)->sd; IMFStreamDescriptor_AddRef(*s); return S_OK; }
static HRESULT WINAPI hst_ReqSample(IMFMediaStream *T, IUnknown *tok)
{
    H23Stream *st = (H23Stream *)T;
    (void)tok;
    IMFSample *smp = NULL;
    IMFMediaBuffer *buf = NULL;
    if (SUCCEEDED(MFCreateSample(&smp)) && SUCCEEDED(MFCreateMemoryBuffer(16, &buf))) {
        IMFMediaBuffer_SetCurrentLength(buf, 16);
        IMFSample_AddBuffer(smp, buf);
        IMFSample_SetSampleTime(smp, 0);
        IMFSample_SetSampleDuration(smp, 100000);
        IMFMediaEventQueue_QueueEventParamUnk(st->q, MEMediaSample, &L_GUID_NULL, S_OK, (IUnknown *)smp);
        IMFMediaBuffer_Release(buf);
        IMFSample_Release(smp);
    }
    return S_OK;
}
static IMFMediaStreamVtbl g_hst_vtbl = { hst_QI, hst_AR, hst_Rel, hst_GE, hst_BGE, hst_EGE, hst_QE, hst_GetSrc, hst_GetSD, hst_ReqSample };

static HRESULT WINAPI hsrc_QI(IMFMediaSource *T, REFIID r, void **pp)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaEventGenerator) || IsEqualIID(r, &IID_IMFMediaSource)) {
        *pp = T; IMFMediaSource_AddRef(T); return S_OK;
    }
    *pp = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI hsrc_AR(IMFMediaSource *T) { return (ULONG)InterlockedIncrement(&((H23Source *)T)->refs); }
static ULONG WINAPI hsrc_Rel(IMFMediaSource *T) { return (ULONG)InterlockedDecrement(&((H23Source *)T)->refs); }
static HRESULT WINAPI hsrc_GE(IMFMediaSource *T, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((H23Source *)T)->q, f, e); }
static HRESULT WINAPI hsrc_BGE(IMFMediaSource *T, IMFAsyncCallback *c, IUnknown *s) { return IMFMediaEventQueue_BeginGetEvent(((H23Source *)T)->q, c, s); }
static HRESULT WINAPI hsrc_EGE(IMFMediaSource *T, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((H23Source *)T)->q, r, e); }
static HRESULT WINAPI hsrc_QE(IMFMediaSource *T, MediaEventType m, REFGUID g, HRESULT h, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((H23Source *)T)->q, m, g, h, v); }
static HRESULT WINAPI hsrc_Chars(IMFMediaSource *T, DWORD *c) { (void)T; *c = 0; return S_OK; }
static HRESULT WINAPI hsrc_CPD(IMFMediaSource *T, IMFPresentationDescriptor **p) { *p = ((H23Source *)T)->pd; IMFPresentationDescriptor_AddRef(*p); return S_OK; }
static HRESULT WINAPI hsrc_Start(IMFMediaSource *T, IMFPresentationDescriptor *p, const GUID *tf, const PROPVARIANT *sp)
{
    H23Source *s = (H23Source *)T;
    (void)p; (void)tf; (void)sp;
    IMFMediaEventQueue_QueueEventParamUnk(s->q, MENewStream, &L_GUID_NULL, S_OK, (IUnknown *)&s->st->iface);
    IMFMediaEventQueue_QueueEventParamVar(s->q, MESourceStarted, &L_GUID_NULL, S_OK, NULL);
    IMFMediaEventQueue_QueueEventParamVar(s->st->q, MEStreamStarted, &L_GUID_NULL, S_OK, NULL);
    return S_OK;
}
static HRESULT WINAPI hsrc_Stop(IMFMediaSource *T) { (void)T; return S_OK; }
static HRESULT WINAPI hsrc_Pause(IMFMediaSource *T) { (void)T; return S_OK; }
static HRESULT WINAPI hsrc_Shut(IMFMediaSource *T) { (void)T; return S_OK; }
static IMFMediaSourceVtbl g_hsrc_vtbl = { hsrc_QI, hsrc_AR, hsrc_Rel, hsrc_GE, hsrc_BGE, hsrc_EGE, hsrc_QE, hsrc_Chars, hsrc_CPD, hsrc_Start, hsrc_Stop, hsrc_Pause, hsrc_Shut };

typedef HRESULT (WINAPI *pfn_MFTRegisterLocal)(IUnknown *, const GUID *, LPCWSTR, UINT32, UINT32, const void *, UINT32, const void *);
typedef HRESULT (WINAPI *pfn_MFTUnregisterLocal)(IUnknown *);

static void test_mfreader_trunc_mt(void)
{
    HMODULE hm = LoadLibraryA("mfplat.dll");
    pfn_MFTRegisterLocal pReg = hm ? (pfn_MFTRegisterLocal)(void *)GetProcAddress(hm, "MFTRegisterLocal") : NULL;
    pfn_MFTUnregisterLocal pUnreg = hm ? (pfn_MFTUnregisterLocal)(void *)GetProcAddress(hm, "MFTUnregisterLocal") : NULL;
    CHECK(pReg && pUnreg, "MFTRegisterLocal missing");
    if (!pReg || !pUnreg) return;

    /* Allocate 2-page region: [RW page][PAGE_NOACCESS], place 3-slot vtable right at end of RW page so slot 10 is unmapped! */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc trunc vtbl");
    if (!pages) return;
    DWORD oldp = 0;
    VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
    void **trunc_vt = (void **)(pages + 4096 - 3 * sizeof(void *));
    trunc_vt[0] = (void *)tmt_QI;
    trunc_vt[1] = (void *)tmt_AR;
    trunc_vt[2] = (void *)tmt_Rel;
    TruncMediaType trunc_mt = { trunc_vt, 1 };

    IMFMediaType *in_mt = NULL, *out_mt = NULL;
    MFCreateMediaType(&in_mt);
    IMFMediaType_SetGUID(in_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(in_mt, &MF_MT_SUBTYPE, &SUB_H23_CUSTOM_IN);
    IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_NUM_CHANNELS, 1);
    IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 8000);
    IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    MFCreateMediaType(&out_mt);
    IMFMediaType_SetGUID(out_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(out_mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFMediaType_SetUINT32(out_mt, &MF_MT_AUDIO_NUM_CHANNELS, 1);
    IMFMediaType_SetUINT32(out_mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 8000);
    IMFMediaType_SetUINT32(out_mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    IMFMediaType_SetUINT32(out_mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 2);
    IMFMediaType_SetUINT32(out_mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 16000);

    MockStreamChangeMft mft;
    memset(&mft, 0, sizeof(mft));
    mft.iface.lpVtbl = &g_mft_vtbl;
    mft.refs = 1;
    mft.trunc_mt = &trunc_mt;
    mft.good_out_mt = out_mt;

    MftCF cf = { { &g_mcf_vtbl }, 1, &mft };
    MFT_REGISTER_TYPE_INFO in_rti = { MFMediaType_Audio, SUB_H23_CUSTOM_IN };
    MFT_REGISTER_TYPE_INFO out_rti = { MFMediaType_Audio, MFAudioFormat_PCM };
    HRESULT hr = pReg((IUnknown *)&cf.iface, &MFT_CATEGORY_AUDIO_DECODER, L"H23TruncMtDec", 0, 1, &in_rti, 1, &out_rti);
    CHECK(hr == S_OK, "MFTRegisterLocal hr=0x%08lx", (unsigned long)hr);

    IMFStreamDescriptor *sd = NULL;
    IMFPresentationDescriptor *pd = NULL;
    MFCreateStreamDescriptor(0, 1, &in_mt, &sd);
    MFCreatePresentationDescriptor(1, &sd, &pd);
    IMFPresentationDescriptor_SelectStream(pd, 0);

    H23Stream st = { { &g_hst_vtbl }, 1, NULL, sd, NULL };
    H23Source src = { { &g_hsrc_vtbl }, 1, NULL, pd, &st };
    st.src = &src.iface;
    MFCreateEventQueue(&st.q);
    MFCreateEventQueue(&src.q);

    IMFSourceReader *sr = NULL;
    hr = MFCreateSourceReaderFromMediaSource(&src.iface, NULL, &sr);
    CHECK(hr == S_OK && sr != NULL, "MFCreateSourceReaderFromMediaSource hr=0x%08lx", (unsigned long)hr);
    if (sr) {
        /* 2a: SetCurrentMediaType exercises try_set_direct_out with truncated avail[0] -> must not crash */
        hr = IMFSourceReader_SetCurrentMediaType(sr, MF_SOURCE_READER_FIRST_AUDIO_STREAM, NULL, out_mt);
        CHECK(hr == S_OK, "T2a SetCurrentMediaType(trunc avail[0]) hr=0x%08lx", (unsigned long)hr);

        /* 2b: ReadSample triggers MF_E_TRANSFORM_STREAM_CHANGE with truncated old_out & cand_t[0] */
        DWORD sidx = 0, sflags = 0;
        LONGLONG ts = 0;
        IMFSample *smp = NULL;
        hr = IMFSourceReader_ReadSample(sr, MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &sidx, &sflags, &ts, &smp);
        CHECK(hr == S_OK && smp != NULL, "T2b ReadSample after trunc STREAM_CHANGE hr=0x%08lx smp=%p", (unsigned long)hr, (void *)smp);
        CHECK((sflags & MF_SOURCE_READERF_CURRENTMEDIATYPECHANGED) != 0,
              "T2b expected CURRENTMEDIATYPECHANGED flags=0x%lx", (unsigned long)sflags);
        CHECK(mft.saw_set_out_good >= 1, "T2b expected SetOutputType(good_out_mt) count=%d", mft.saw_set_out_good);
        if (smp) IMFSample_Release(smp);

        /* 2c: GetCurrentMediaType succeeds cleanly */
        IMFMediaType *cur = NULL;
        hr = IMFSourceReader_GetCurrentMediaType(sr, MF_SOURCE_READER_FIRST_AUDIO_STREAM, &cur);
        CHECK(hr == S_OK && cur != NULL, "T2c GetCurrentMediaType hr=0x%08lx", (unsigned long)hr);
        if (cur) IMFMediaType_Release(cur);

        IMFSourceReader_Release(sr);
    }

    pUnreg((IUnknown *)&cf.iface);
    IMFMediaEventQueue_Release(st.q);
    IMFMediaEventQueue_Release(src.q);
    IMFPresentationDescriptor_Release(pd);
    IMFStreamDescriptor_Release(sd);
    IMFMediaType_Release(in_mt);
    IMFMediaType_Release(out_mt);
    VirtualProtect(pages + 4096, 4096, PAGE_READWRITE, &oldp);
    VirtualFree(pages, 0, MEM_RELEASE);
}

/* =========================================================================
 * T3: wldap32 Class 2 #14 (TerminateThread during SSL_connect)
 *     + P1 #2 (SEH unwind leaks of host/tokens/sni/controls across callbacks)
 * ========================================================================= */
static volatile LONG g_ldap_hits = 0;
static HANDLE g_ldap_ev = NULL;

static BOOLEAN __cdecl ldap_cb_seh(PLDAP ld, PCCERT_CONTEXT *cert)
{
    (void)ld;
    if (cert && *cert) { CertFreeCertificateContext(*cert); *cert = NULL; }
    InterlockedIncrement(&g_ldap_hits);
    RaiseException(EXC_H23C2, 0, 0, NULL);
    return FALSE;
}

static BOOLEAN __cdecl ldap_cb_accept(PLDAP ld, PCCERT_CONTEXT *cert)
{
    (void)ld;
    if (cert && *cert) { CertFreeCertificateContext(*cert); *cert = NULL; }
    InterlockedIncrement(&g_ldap_hits);
    return TRUE;
}

static BOOLEAN __cdecl ldap_cb_pause(PLDAP ld, PCCERT_CONTEXT *cert)
{
    (void)ld;
    if (cert && *cert) { CertFreeCertificateContext(*cert); *cert = NULL; }
    if (g_ldap_ev) SetEvent(g_ldap_ev);
    Sleep(10000);
    return TRUE;
}

typedef struct { LDAP *ld; ULONG rc_conn; ULONG rc_bind; } LdapThrCtx;

static DWORD WINAPI ldap_term_connect_thr(void *p)
{
    LDAP *ld = (LDAP *)p;
    (void)ldap_connect(ld, NULL);
    return 0;
}

static DWORD WINAPI ldap_peer_thr(void *p)
{
    LdapThrCtx *c = (LdapThrCtx *)p;
    LDAP_TIMEVAL tv = { 1, 0 };
    c->rc_conn = ldap_connect(c->ld, &tv);
    if (c->rc_conn == LDAP_SUCCESS)
        c->rc_bind = ldap_simple_bind_sA(c->ld, "cn=h23c2", "pw");
    return 0;
}

static void test_wldap_tls(ULONG port)
{
    /* 3a: LDAPS connect with long multi-token host string (>64B -> heap std::string/vector) + SEH unwind */
    {
        char long_hosts[160];
        snprintf(long_hosts, sizeof(long_hosts),
                 "127.0.0.1:%lu 127.0.0.1:%lu 127.0.0.1:%lu 127.0.0.1:%lu",
                 (unsigned long)port, (unsigned long)port, (unsigned long)port, (unsigned long)port);
        LDAP *ld = ldap_sslinitA(long_hosts, port, 1);
        CHECK(ld != NULL, "3a ldap_sslinitA failed");
        if (ld) {
            ULONG ver = LDAP_VERSION3;
            ldap_set_optionW(ld, LDAP_OPT_PROTOCOL_VERSION, &ver);
            ldap_set_optionW(ld, LDAP_OPT_SERVER_CERTIFICATE, (void *)ldap_cb_seh);
            for (int iter = 0; iter < 6; iter++) {
                g_ldap_hits = 0;
                int caught = 0;
                RUN_CATCH(caught, { (void)ldap_connect(ld, NULL); });
                CHECK(caught == 1 && g_seh_code == EXC_H23C2 && g_ldap_hits == 1,
                      "3a iter=%d LDAPS SEH unwind caught=%d hits=%ld", iter, caught, (long)g_ldap_hits);
            }
            /* Peer thread must connect & bind cleanly (s->connecting not wedged) */
            ldap_set_optionW(ld, LDAP_OPT_SERVER_CERTIFICATE, (void *)ldap_cb_accept);
            LdapThrCtx pc = { ld, 0xFFFF, 0xFFFF };
            HANDLE th = CreateThread(NULL, 0, ldap_peer_thr, &pc, 0, NULL);
            DWORD w = WaitForSingleObject(th, 2500);
            CHECK(w == WAIT_OBJECT_0 && pc.rc_conn == LDAP_SUCCESS && pc.rc_bind == LDAP_SUCCESS,
                  "3a peer connect/bind w=%lu conn=%lu bind=%lu", (unsigned long)w, (unsigned long)pc.rc_conn, (unsigned long)pc.rc_bind);
            if (w != WAIT_OBJECT_0) TerminateThread(th, 1);
            CloseHandle(th);
            ldap_unbind(ld);
        }
    }

    /* 3b: StartTLS A & W with LDAPControl entries + SEH unwind in VERIFYSERVERCERT */
    for (int wide = 0; wide < 2; wide++) {
        LDAP *ld = ldap_initA("127.0.0.1", port);
        CHECK(ld != NULL, "3b ldap_initA wide=%d", wide);
        if (ld) {
            ULONG ver = LDAP_VERSION3;
            ldap_set_optionW(ld, LDAP_OPT_PROTOCOL_VERSION, &ver);
            ldap_set_optionW(ld, LDAP_OPT_SERVER_CERTIFICATE, (void *)ldap_cb_seh);
            g_ldap_hits = 0;
            int caught = 0;
            if (!wide) {
                LDAPControlA ctrl = { (char *)"1.2.3.4.5.6.7.8.9.10", { 4, (char *)"abcd" }, FALSE };
                LDAPControlA *ctrls[2] = { &ctrl, NULL };
                RUN_CATCH(caught, { (void)ldap_start_tls_sA(ld, NULL, NULL, ctrls, NULL); });
            } else {
                LDAPControlW ctrl = { (WCHAR *)L"1.2.3.4.5.6.7.8.9.10", { 4, (char *)"abcd" }, FALSE };
                LDAPControlW *ctrls[2] = { &ctrl, NULL };
                RUN_CATCH(caught, { (void)ldap_start_tls_sW(ld, NULL, NULL, ctrls, NULL); });
            }
            CHECK(caught == 1 && g_ldap_hits == 1, "3b StartTLS wide=%d SEH caught=%d hits=%ld", wide, caught, (long)g_ldap_hits);
            ldap_unbind(ld);
        }
    }

    /* 3c: Class 2 #14 — TerminateThread mid-SSL_connect/VERIFYSERVERCERT must not deadlock OpenSSL/glibc or wedge session */
    {
        LDAP *ld = ldap_sslinitA("127.0.0.1", port, 1);
        CHECK(ld != NULL, "3c ldap_sslinitA");
        if (ld) {
            ULONG ver = LDAP_VERSION3;
            ldap_set_optionW(ld, LDAP_OPT_PROTOCOL_VERSION, &ver);
            g_ldap_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            ldap_set_optionW(ld, LDAP_OPT_SERVER_CERTIFICATE, (void *)ldap_cb_pause);
            HANDLE th = CreateThread(NULL, 0, ldap_term_connect_thr, ld, 0, NULL);
            CHECK(th != NULL, "3c CreateThread");
            if (th) {
                DWORD w = WaitForSingleObject(g_ldap_ev, 2500);
                CHECK(w == WAIT_OBJECT_0, "3c callback entered w=%lu", (unsigned long)w);
                CHECK(TerminateThread(th, 1) != 0, "3c TerminateThread");
                CHECK(WaitForSingleObject(th, 2500) == WAIT_OBJECT_0, "3c WaitForSingleObject");
                CloseHandle(th);
            }
            CloseHandle(g_ldap_ev);
            g_ldap_ev = NULL;

            /* Reconnect on SAME session + fresh session to verify OpenSSL + s->connecting are clean */
            ldap_set_optionW(ld, LDAP_OPT_SERVER_CERTIFICATE, (void *)ldap_cb_accept);
            LDAP_TIMEVAL tv = { 1, 0 };
            ULONG rc1 = ldap_connect(ld, &tv);
            ULONG rc2 = (rc1 == LDAP_SUCCESS) ? ldap_simple_bind_sA(ld, "cn=h23c2_post", "pw") : 0xFFFF;
            CHECK(rc1 == LDAP_SUCCESS && rc2 == LDAP_SUCCESS,
                  "3c post-TerminateThread connect/bind rc1=%lu rc2=%lu", (unsigned long)rc1, (unsigned long)rc2);
            ldap_unbind(ld);
        }
    }
}

int main(int argc, char **argv)
{
    PVOID veh = AddVectoredExceptionHandler(1, h23_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    if (argc >= 3 && strcmp(argv[1], "tls") == 0) {
        ULONG port = (ULONG)strtoul(argv[2], NULL, 10);
        CHECK(port > 0, "valid TLS port");
        if (port > 0) test_wldap_tls(port);
        if (veh) RemoveVectoredExceptionHandler(veh);
        printf("checks=%d fails=%d\n", g_checks, g_fails);
        if (g_fails == 0) printf("TEST_H23_SYS_C2_1440 TLS OK\n");
        return g_fails ? 1 : 0;
    }

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET);

    test_powrprof();
    test_mlang();
    test_mapi32();
    test_dsound_cfg();
    test_mf_ext_pv();
    test_mfreader_wav_term();
    test_richedit();
    test_richedit_term();
    test_d3drm();
    test_mfreader_trunc_mt();

    MFShutdown();
    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    printf("checks=%d fails=%d\n", g_checks, g_fails);
    if (g_fails == 0) printf("TEST_H23_SYS_C2_1440 OK\n");
    return g_fails ? 1 : 0;
}

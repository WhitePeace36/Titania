/*
 * Regression tests for Tier 3 Batch 1F review findings:
 *  1. CN8 (src/winrt_classes_ext.cpp): IMemoryBufferReference::add_Closed must
 *     probe 4 vtable slots (slot 3 Invoke is called by Close), rejecting a
 *     3-slot IUnknown whose slot 3 lies in PAGE_NOACCESS without crashing.
 *  2. CN12 (src/p2_web_mshtml_classes.cpp): synchronous HTTP ProtocolObj::Read
 *     drained to S_FALSE inside ReportData must not fire a duplicate ReportData
 *     or a re-entrant ReportResult inside ReportData.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <ole2.h>
#include <urlmon.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. CN8: IMemoryBufferReference::add_Closed 4-slot probe ---- */
typedef HRESULT (WINAPI *PFN_RoGetAF)(void *, const GUID *, void **);
typedef HRESULT (WINAPI *PFN_WinCreateStr)(const WCHAR *, UINT32, void **);
typedef HRESULT (WINAPI *PFN_WinDeleteStr)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_QI)(void *, const GUID *, void **);
typedef ULONG   (STDMETHODCALLTYPE *PFN_AddRef)(void *);
typedef ULONG   (STDMETHODCALLTYPE *PFN_Rel)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_U32Obj)(void *, UINT32, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Obj)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Void)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AddClosed)(void *, void *, INT64 *);

#define VC(p, idx, fn) ((fn)((*(void ***)(p))[(idx)]))

typedef struct { void **vtbl; LONG refs; int invoked; } TinyHandler;
static HRESULT STDMETHODCALLTYPE th_qi(void *t, const GUID *iid, void **out)
{
    (void)t; (void)iid;
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE th_addref(void *t) { return (ULONG)InterlockedIncrement(&((TinyHandler *)t)->refs); }
static ULONG STDMETHODCALLTYPE th_release(void *t) { return (ULONG)InterlockedDecrement(&((TinyHandler *)t)->refs); }
static HRESULT STDMETHODCALLTYPE th_invoke(void *t, void *sender, void *args)
{
    (void)sender; (void)args;
    ((TinyHandler *)t)->invoked++;
    return S_OK;
}

static void test_memref_add_closed_probe(void)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    CHECK(combase != NULL, "LoadLibrary(combase.dll)");
    if (!combase) return;
    PFN_RoGetAF pRoGetAF = (PFN_RoGetAF)(void *)GetProcAddress(combase, "RoGetActivationFactory");
    PFN_WinCreateStr pCreateStr = (PFN_WinCreateStr)(void *)GetProcAddress(combase, "WindowsCreateString");
    PFN_WinDeleteStr pDeleteStr = (PFN_WinDeleteStr)(void *)GetProcAddress(combase, "WindowsDeleteString");
    CHECK(pRoGetAF && pCreateStr && pDeleteStr, "combase WinRT exports");
    if (!pRoGetAF || !pCreateStr || !pDeleteStr) { FreeLibrary(combase); return; }

    static const GUID kIID_MBF = { 0xfbc4dd2b, 0x245b, 0x11e4, { 0xaf,0x98,0x68,0x94,0x23,0x26,0x0c,0xf8 } };
    static const GUID kIID_Cl  = { 0x30d5a829, 0x7fa4, 0x4026, { 0x83,0xbb,0xd7,0x5b,0xae,0x4e,0xa9,0x9e } };
    const WCHAR *name = L"Windows.Foundation.MemoryBuffer";
    void *hs = NULL, *mbf = NULL, *mb = NULL, *ref = NULL, *cl = NULL;
    CHECK(pCreateStr(name, (UINT32)wcslen(name), &hs) == S_OK && hs, "WindowsCreateString");
    CHECK(pRoGetAF(hs, &kIID_MBF, &mbf) == S_OK && mbf, "RoGetActivationFactory(MemoryBuffer)");
    if (hs) pDeleteStr(hs);
    if (!mbf) { FreeLibrary(combase); return; }

    CHECK(VC(mbf, 6, PFN_U32Obj)(mbf, 64, &mb) == S_OK && mb, "MemoryBuffer::Create");
    if (mb) {
        CHECK(VC(mb, 6, PFN_Obj)(mb, &ref) == S_OK && ref, "MemoryBuffer::CreateReference");
        if (ref) {
            /* Place a 3-slot vtable right before a PAGE_NOACCESS guard page so slot 3 is unmapped */
            BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            CHECK(pages != NULL, "VirtualAlloc 2 pages");
            if (pages) {
                DWORD oldp = 0;
                VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
                void **vt3 = (void **)(pages + 4096) - 3;
                vt3[0] = (void *)th_qi;
                vt3[1] = (void *)th_addref;
                vt3[2] = (void *)th_release;
                TinyHandler bad3 = { vt3, 1, 0 };
                INT64 tok = 99;
                HRESULT hr = VC(ref, 7, PFN_AddClosed)(ref, &bad3, &tok);
                CHECK(hr == E_INVALIDARG && tok == 0 && bad3.refs == 1,
                      "add_Closed(3-slot) hr=0x%08lx tok=%lld refs=%ld", (unsigned long)hr, (long long)tok, (long)bad3.refs);
                VirtualFree(pages, 0, MEM_RELEASE);
            }

            /* Valid 4-slot handler succeeds and fires on Close() */
            void *vt4[4] = { (void *)th_qi, (void *)th_addref, (void *)th_release, (void *)th_invoke };
            TinyHandler good4 = { vt4, 1, 0 };
            INT64 tok = 0;
            HRESULT hr = VC(ref, 7, PFN_AddClosed)(ref, &good4, &tok);
            CHECK(hr == S_OK && tok != 0, "add_Closed(4-slot) hr=0x%08lx tok=%lld", (unsigned long)hr, (long long)tok);
            if (VC(ref, 0, PFN_QI)(ref, &kIID_Cl, &cl) == S_OK && cl) {
                CHECK(VC(cl, 6, PFN_Void)(cl) == S_OK, "MemoryBufferReference::Close");
                VC(cl, 2, PFN_Rel)(cl);
            }
            CHECK(good4.invoked == 1 && good4.refs == 1, "Close invoked=%d refs=%ld", good4.invoked, (long)good4.refs);
            VC(ref, 2, PFN_Rel)(ref);
        }
        VC(mb, 2, PFN_Rel)(mb);
    }
    VC(mbf, 2, PFN_Rel)(mbf);
    FreeLibrary(combase);
}

/* ---- 2. CN12: Sync HTTP ProtocolObj::Read drained inside ReportData ---- */
static SOCKET g_srv = INVALID_SOCKET;
static DWORD WINAPI http_srv_thread(LPVOID arg)
{
    (void)arg;
    SOCKET c = accept(g_srv, NULL, NULL);
    if (c != INVALID_SOCKET) {
        char req[1024];
        recv(c, req, sizeof req, 0);
        const char *resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 16\r\nConnection: close\r\n\r\nHELLO-SYNC-READ!";
        send(c, resp, (int)strlen(resp), 0);
        closesocket(c);
    }
    return 0;
}

typedef struct {
    IInternetBindInfo bi;
    LONG refs;
} SyncBi;
static HRESULT WINAPI sbi_qi(IInternetBindInfo *i, REFIID r, void **p)
{
    *p = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IInternetBindInfo)) { *p = i; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI sbi_addref(IInternetBindInfo *i) { return (ULONG)InterlockedIncrement(&((SyncBi *)i)->refs); }
static ULONG WINAPI sbi_release(IInternetBindInfo *i) { return (ULONG)InterlockedDecrement(&((SyncBi *)i)->refs); }
static HRESULT WINAPI sbi_getinfo(IInternetBindInfo *i, DWORD *f, BINDINFO *bi)
{
    (void)i;
    if (f) *f = 0; /* synchronous */
    if (bi) bi->dwBindVerb = BINDVERB_GET;
    return S_OK;
}
static HRESULT WINAPI sbi_getstr(IInternetBindInfo *i, ULONG t, LPOLESTR *s, ULONG el, ULONG *f)
{ (void)i; (void)t; (void)s; (void)el; if (f) *f = 0; return E_NOTIMPL; }
static IInternetBindInfoVtbl g_sbi_vtbl = { sbi_qi, sbi_addref, sbi_release, sbi_getinfo, sbi_getstr };

typedef struct {
    IInternetProtocolSink sink;
    LONG refs;
    IInternetProtocol *proto;
    int cnt_data;
    DWORD last_bscf;
    int in_report_data;
    int cnt_result;
    int nested_result;
    HRESULT result_hr;
    int saw_s_false;
    char body[64];
    ULONG body_len;
} SyncDrainSink;

static HRESULT WINAPI sds_qi(IInternetProtocolSink *i, REFIID r, void **p)
{
    *p = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IInternetProtocolSink)) { *p = i; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI sds_addref(IInternetProtocolSink *i) { return (ULONG)InterlockedIncrement(&((SyncDrainSink *)i)->refs); }
static ULONG WINAPI sds_release(IInternetProtocolSink *i) { return (ULONG)InterlockedDecrement(&((SyncDrainSink *)i)->refs); }
static HRESULT WINAPI sds_switch(IInternetProtocolSink *i, PROTOCOLDATA *d) { (void)i; (void)d; return S_OK; }
static HRESULT WINAPI sds_prog(IInternetProtocolSink *i, ULONG s, LPCWSTR t) { (void)i; (void)s; (void)t; return S_OK; }
static HRESULT WINAPI sds_data(IInternetProtocolSink *i, DWORD bscf, ULONG p, ULONG m)
{
    SyncDrainSink *s = (SyncDrainSink *)i;
    (void)p; (void)m;
    s->cnt_data++;
    s->last_bscf = bscf;
    s->in_report_data = 1;
    if (s->proto) {
        for (int k = 0; k < 16; k++) {
            ULONG got = 0;
            ULONG room = (ULONG)(sizeof(s->body) - 1 - s->body_len);
            char tmp[32];
            HRESULT rhr = IInternetProtocol_Read(s->proto, tmp, room < sizeof(tmp) ? room : (ULONG)sizeof(tmp), &got);
            if (got > 0 && s->body_len + got < sizeof(s->body)) {
                memcpy(s->body + s->body_len, tmp, got);
                s->body_len += got;
                s->body[s->body_len] = 0;
            }
            if (rhr == S_FALSE) { s->saw_s_false = 1; break; }
            if (FAILED(rhr) || got == 0) break;
        }
    }
    s->in_report_data = 0;
    return S_OK;
}
static HRESULT WINAPI sds_res(IInternetProtocolSink *i, HRESULT hr, DWORD err, LPCWSTR t)
{
    SyncDrainSink *s = (SyncDrainSink *)i;
    (void)err; (void)t;
    s->cnt_result++;
    s->result_hr = hr;
    if (s->in_report_data) s->nested_result++;
    return S_OK;
}
static IInternetProtocolSinkVtbl g_sds_vtbl = { sds_qi, sds_addref, sds_release, sds_switch, sds_prog, sds_data, sds_res };

static void test_sync_http_drain_in_report_data(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    g_srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(g_srv != INVALID_SOCKET && bind(g_srv, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(g_srv, 1) == 0,
          "loopback listen");
    int slen = sizeof sa;
    getsockname(g_srv, (struct sockaddr *)&sa, &slen);
    WORD port = ntohs(sa.sin_port);
    HANDLE th = CreateThread(NULL, 0, http_srv_thread, NULL, 0, NULL);

    HMODULE urlmon = LoadLibraryA("urlmon.dll");
    typedef HRESULT (WINAPI *PFN_CoInternetGetSession)(DWORD, IInternetSession **, DWORD);
    PFN_CoInternetGetSession pGetSess = urlmon ? (PFN_CoInternetGetSession)(void *)GetProcAddress(urlmon, "CoInternetGetSession") : NULL;
    IInternetSession *sess = NULL;
    CHECK(pGetSess && pGetSess(0, &sess, 0) == S_OK && sess, "CoInternetGetSession");
    if (sess) {
        WCHAR url[128];
        swprintf(url, 128, L"http://127.0.0.1:%u/syncdrain", (unsigned)port);
        IInternetProtocol *bp = NULL;
        CHECK(IInternetSession_CreateBinding(sess, NULL, url, NULL, NULL, &bp, 0) == S_OK && bp, "CreateBinding(http)");
        if (bp) {
            SyncBi bi = { { &g_sbi_vtbl }, 1 };
            SyncDrainSink ds;
            memset(&ds, 0, sizeof ds);
            ds.sink.lpVtbl = &g_sds_vtbl;
            ds.refs = 1;
            ds.proto = bp;
            ds.result_hr = E_FAIL;
            HRESULT hr = IInternetProtocol_Start(bp, url, &ds.sink, &bi.bi, 0, 0);
            DWORD want_bscf = BSCF_FIRSTDATANOTIFICATION | BSCF_LASTDATANOTIFICATION | BSCF_DATAFULLYAVAILABLE;
            CHECK(hr == S_OK, "Start hr=0x%08lx", (unsigned long)hr);
            CHECK(ds.cnt_data == 1 && ds.last_bscf == want_bscf,
                  "ReportData count=%d bscf=0x%lx (want 1, 0x%lx)", ds.cnt_data, (unsigned long)ds.last_bscf, (unsigned long)want_bscf);
            CHECK(ds.cnt_result == 1 && ds.result_hr == S_OK && ds.nested_result == 0,
                  "ReportResult count=%d hr=0x%08lx nested=%d", ds.cnt_result, (unsigned long)ds.result_hr, ds.nested_result);
            CHECK(ds.saw_s_false == 1 && ds.body_len == 16 && memcmp(ds.body, "HELLO-SYNC-READ!", 16) == 0,
                  "drain s_false=%d len=%lu body='%s'", ds.saw_s_false, (unsigned long)ds.body_len, ds.body);
            IInternetProtocol_Terminate(bp, 0);
            IInternetProtocol_Release(bp);
        }
        IInternetSession_Release(sess);
    }
    if (urlmon) FreeLibrary(urlmon);
    if (th) { WaitForSingleObject(th, 3000); CloseHandle(th); }
    if (g_srv != INVALID_SOCKET) closesocket(g_srv);
    WSACleanup();
}

int main(void)
{
    CoInitialize(NULL);
    test_memref_add_closed_probe();
    test_sync_http_drain_in_report_data();
    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_T3_W1F_NETSEC_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_T3_W1F_NETSEC_1440 OK\n");
    return 0;
}

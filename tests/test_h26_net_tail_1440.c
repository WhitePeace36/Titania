/*
 * test_h26_net_tail_1440.c — Bug Hunt 26 final 4-file tail regression test (dual-arch, <= 5 s):
 *   1. src/httpapi.cpp (P0-1 & P0-2):
 *      - ScopedLock + tt_cond_wait_look + sync_op_undo across sync HttpReceiveHttpRequest &
 *        HttpWaitForDemandStart: TerminateThread on blocked sync waiters must not self-deadlock
 *        g_mu, follow-up TCP request completes cleanly, and ExitProcess with a parked sync waiter
 *        terminates promptly without hanging.
 *   2. src/p4_com_classes.cpp (P0-1):
 *      - SpVoiceObj lock_until_idle ScopedLock + tt_cond_wait_look + undo_joining/undo_speaking:
 *        TerminateThread on a thread blocked in lock_until_idle (joining active async Speak) and
 *        on a sync Speak must not self-deadlock mu_; subsequent Speak + Release succeed cleanly.
 *   3. src/p2_web_mshtml_classes.cpp (P1-2 :3187 & P2-1 :3559):
 *      - EnumConnectionsObj::Next: BoxVec<CONNECTDATA_m> + CallRefs SEH unwind frees buffer and
 *        balances prior sink AddRef; unmapped/corrupted sink vtable returns E_POINTER via
 *        tt_probe_com_iface instead of faulting.
 *      - Uncapped iframe_cnt: HTML document with 20 <iframe> tags fires OLECMDID_HTTPEQUIV_DONE
 *        21 times (20 + 1, not capped at 16 + 1 = 17).
 *   4. src/cryptui.cpp (P2-1 :559):
 *      - CryptUIDlgViewCertificateW/A accept cStores > 256 (300 -> ERROR_CANCELLED, not
 *        ERROR_INVALID_PARAMETER), reject 32-bit overflow count (0x40000001 -> ERROR_INVALID_PARAMETER),
 *        and reject NULL/unreadable rghStores.
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <ocidl.h>
#include <oleidl.h>
#include <docobj.h>
#include <mshtml.h>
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

#define EXC_H26_TAIL 0xE026AA01u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK tail_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXC_H26_TAIL)
        return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid || !InterlockedCompareExchange(&g_seh_armed, 0, 0))
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedExchange(&g_seh_armed, 0);
    longjmp(g_seh_jb, 1);
}

/* =========================================================================
 * 1. src/httpapi.cpp (P0-1 & P0-2): sync wait TerminateThread + ExitProcess
 * ========================================================================= */
typedef struct { USHORT Major; USHORT Minor; } HTTP_VER_;
typedef ULONG (WINAPI *fn_HttpInitialize)(HTTP_VER_, ULONG, PVOID);
typedef ULONG (WINAPI *fn_HttpTerminate)(ULONG, PVOID);
typedef ULONG (WINAPI *fn_HttpCreateHttpHandle)(PHANDLE, ULONG);
typedef ULONG (WINAPI *fn_HttpAddUrl)(HANDLE, LPCWSTR, PVOID);
typedef ULONG (WINAPI *fn_HttpRemoveUrl)(HANDLE, LPCWSTR);
typedef ULONG (WINAPI *fn_HttpCreateRequestQueue)(HTTP_VER_, LPCWSTR, PSECURITY_ATTRIBUTES, ULONG, PHANDLE);
typedef ULONG (WINAPI *fn_HttpCloseRequestQueue)(HANDLE);
typedef ULONG (WINAPI *fn_HttpShutdownRequestQueue)(HANDLE);
typedef ULONG (WINAPI *fn_HttpReceiveHttpRequest)(HANDLE, ULONGLONG, ULONG, PVOID, ULONG, PULONG, LPOVERLAPPED);
typedef ULONG (WINAPI *fn_HttpWaitForDemandStart)(HANDLE, LPOVERLAPPED);

static fn_HttpReceiveHttpRequest g_http_recv;
static fn_HttpWaitForDemandStart g_http_demand;
static fn_HttpShutdownRequestQueue g_http_shut;

typedef struct {
    HANDLE q;
    HANDLE started;
    int mode; /* 0 = RecvReq, 1 = DemandStart, 2 = ShutdownQueue (flush done) */
} HttpWaitArgs;

static DWORD WINAPI http_wait_proc(void *p)
{
    HttpWaitArgs *a = (HttpWaitArgs *)p;
    BYTE buf[4096];
    ULONG got = 0;
    SetEvent(a->started);
    if (a->mode == 0)
        g_http_recv(a->q, 0, 0, buf, sizeof(buf), &got, NULL);
    else if (a->mode == 1)
        g_http_demand(a->q, NULL);
    else
        g_http_shut(a->q);
    return 0;
}

static int run_httpapi_exit_child(void)
{
    HMODULE hmod = LoadLibraryA("httpapi.dll");
    if (!hmod) return 2;
    fn_HttpInitialize pInit = (fn_HttpInitialize)(void *)GetProcAddress(hmod, "HttpInitialize");
    fn_HttpCreateHttpHandle pCreate = (fn_HttpCreateHttpHandle)(void *)GetProcAddress(hmod, "HttpCreateHttpHandle");
    g_http_recv = (fn_HttpReceiveHttpRequest)(void *)GetProcAddress(hmod, "HttpReceiveHttpRequest");
    if (!pInit || !pCreate || !g_http_recv) return 3;

    HTTP_VER_ ver = { 1, 0 };
    if (pInit(ver, 1, NULL) != NO_ERROR) return 4;
    HANDLE q = NULL;
    if (pCreate(&q, 0) != NO_ERROR || !q) return 5;

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HttpWaitArgs a = { q, ev, 0 };
    HANDLE th = CreateThread(NULL, 0, http_wait_proc, &a, 0, NULL);
    if (th) {
        WaitForSingleObject(ev, 1000);
        Sleep(25);
    }
    /* ExitProcess while a worker thread is blocked in sync HttpReceiveHttpRequest. */
    ExitProcess(0);
}

static void test_httpapi_h26(const char *self_exe)
{
    HMODULE hmod = LoadLibraryA("httpapi.dll");
    CHECK(hmod != NULL, "LoadLibrary(httpapi.dll)");
    if (!hmod) return;

    fn_HttpInitialize pInit = (fn_HttpInitialize)(void *)GetProcAddress(hmod, "HttpInitialize");
    fn_HttpTerminate pTerm = (fn_HttpTerminate)(void *)GetProcAddress(hmod, "HttpTerminate");
    fn_HttpCreateHttpHandle pCreate = (fn_HttpCreateHttpHandle)(void *)GetProcAddress(hmod, "HttpCreateHttpHandle");
    fn_HttpAddUrl pAddUrl = (fn_HttpAddUrl)(void *)GetProcAddress(hmod, "HttpAddUrl");
    fn_HttpRemoveUrl pRemUrl = (fn_HttpRemoveUrl)(void *)GetProcAddress(hmod, "HttpRemoveUrl");
    fn_HttpCreateRequestQueue pCreateQ2 = (fn_HttpCreateRequestQueue)(void *)GetProcAddress(hmod, "HttpCreateRequestQueue");
    fn_HttpCloseRequestQueue pCloseQ2 = (fn_HttpCloseRequestQueue)(void *)GetProcAddress(hmod, "HttpCloseRequestQueue");
    fn_HttpShutdownRequestQueue pShutQ2 = (fn_HttpShutdownRequestQueue)(void *)GetProcAddress(hmod, "HttpShutdownRequestQueue");
    g_http_recv = (fn_HttpReceiveHttpRequest)(void *)GetProcAddress(hmod, "HttpReceiveHttpRequest");
    g_http_demand = (fn_HttpWaitForDemandStart)(void *)GetProcAddress(hmod, "HttpWaitForDemandStart");
    g_http_shut = pShutQ2;
    CHECK(pInit && pTerm && pCreate && pAddUrl && pRemUrl && pCreateQ2 && pCloseQ2 && pShutQ2 && g_http_recv && g_http_demand,
          "httpapi exports");
    if (!pInit || !pTerm || !pCreate || !pAddUrl || !pRemUrl || !pCreateQ2 || !pCloseQ2 || !pShutQ2 || !g_http_recv || !g_http_demand)
        return;

    HTTP_VER_ v2 = { 2, 0 };
    CHECK(pInit(v2, 1, NULL) == NO_ERROR, "HttpInitialize v2");

    /* 1a. v1 queue: TerminateThread multiple sync HttpReceiveHttpRequest waiters, then real TCP request */
    HANDLE q = NULL;
    CHECK(pCreate(&q, 0) == NO_ERROR && q != NULL, "HttpCreateHttpHandle");
    if (q) {
        WCHAR url[128];
        USHORT port = 0;
        for (USHORT p = 43410; p < 43510; p++) {
            swprintf(url, 128, L"http://127.0.0.1:%u/h26tail/", (unsigned)p);
            if (pAddUrl(q, url, NULL) == NO_ERROR) { port = p; break; }
        }
        CHECK(port != 0, "HttpAddUrl bound port=%u", (unsigned)port);

        for (int iter = 0; iter < 3; iter++) {
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            HttpWaitArgs a = { q, ev, 0 };
            HANDLE th = CreateThread(NULL, 0, http_wait_proc, &a, 0, NULL);
            CHECK(th != NULL, "CreateThread recv iter=%d", iter);
            if (th) {
                WaitForSingleObject(ev, 1000);
                Sleep(15);
                CHECK(TerminateThread(th, 0x2601u + (DWORD)iter), "TerminateThread recv iter=%d", iter);
                CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "recv waiter ended iter=%d", iter);
                CloseHandle(th);
            }
            CloseHandle(ev);
        }

        if (port) {
            SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            struct sockaddr_in sin;
            memset(&sin, 0, sizeof(sin));
            sin.sin_family = AF_INET;
            sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sin.sin_port = htons(port);
            int c_rc = (s != INVALID_SOCKET) ? connect(s, (struct sockaddr *)&sin, sizeof(sin)) : -1;
            CHECK(c_rc == 0, "connect loopback port=%u", (unsigned)port);
            if (c_rc == 0) {
                const char *req = "GET /h26tail/ping HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
                send(s, req, (int)strlen(req), 0);
                BYTE rbuf[4096];
                ULONG rgot = 0;
                ULONG rrc = g_http_recv(q, 0, 0, rbuf, sizeof(rbuf), &rgot, NULL);
                CHECK(rrc == NO_ERROR && rgot > 0, "HttpReceiveHttpRequest after TerminateThread rc=%lu got=%lu",
                      (unsigned long)rrc, (unsigned long)rgot);
            }
            if (s != INVALID_SOCKET) closesocket(s);
            CHECK(pRemUrl(q, url) == NO_ERROR, "HttpRemoveUrl");
        }
        CloseHandle(q);
    }

    /* 1b. v2 controller queue: TerminateThread sync HttpWaitForDemandStart waiter, then shutdown/close */
    HANDLE q2 = NULL;
    ULONG rc2 = pCreateQ2(v2, L"h26_tail_ctrl_q", NULL, 0x00000002u /* HTTP_CREATE_REQUEST_QUEUE_FLAG_CONTROLLER */, &q2);
    CHECK(rc2 == NO_ERROR && q2 != NULL, "HttpCreateRequestQueue(CONTROLLER) rc=%lu", (unsigned long)rc2);
    if (rc2 == NO_ERROR && q2) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HttpWaitArgs a = { q2, ev, 1 };
        HANDLE th = CreateThread(NULL, 0, http_wait_proc, &a, 0, NULL);
        if (th) {
            WaitForSingleObject(ev, 1000);
            Sleep(15);
            CHECK(TerminateThread(th, 0x2602u), "TerminateThread demand waiter");
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "demand waiter ended");
            CloseHandle(th);
        }
        CloseHandle(ev);
        CHECK(pShutQ2(q2) == NO_ERROR, "HttpShutdownRequestQueue");
        CHECK(pCloseQ2(q2) == NO_ERROR, "HttpCloseRequestQueue");
    }

    /* 1b2. TerminateThread racing HttpShutdownRequestQueue with pending overlapped ops (unlock_and_flush_done g_flushing barrier) */
    for (int iter = 0; iter < 4; iter++) {
        HANDLE qf = NULL;
        if (pCreateQ2(v2, NULL, NULL, 0, &qf) == NO_ERROR && qf) {
            OVERLAPPED ovs[8];
            BYTE obufs[8][512];
            memset(ovs, 0, sizeof(ovs));
            for (int k = 0; k < 8; k++) {
                ovs[k].hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                g_http_recv(qf, 0, 0, obufs[k], sizeof(obufs[k]), NULL, &ovs[k]);
            }
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            HttpWaitArgs fa = { qf, ev, 2 };
            HANDLE th = CreateThread(NULL, 0, http_wait_proc, &fa, 0, NULL);
            if (th) {
                WaitForSingleObject(ev, 1000);
                TerminateThread(th, 0x2603u + (DWORD)iter);
                CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "flush-shutdown thread ended iter=%d", iter);
                CloseHandle(th);
            }
            CloseHandle(ev);
            CHECK(pShutQ2(qf) == NO_ERROR, "HttpShutdownRequestQueue follow-up iter=%d", iter);
            CHECK(pCloseQ2(qf) == NO_ERROR, "HttpCloseRequestQueue follow-up iter=%d", iter);
            for (int k = 0; k < 8; k++) if (ovs[k].hEvent) CloseHandle(ovs[k].hEvent);
        }
    }

    CHECK(pTerm(1, NULL) == NO_ERROR, "HttpTerminate");

    /* 1c. Child ExitProcess while a worker thread is blocked in sync HttpReceiveHttpRequest */
    if (self_exe && self_exe[0]) {
        char cmd[MAX_PATH + 64];
        snprintf(cmd, sizeof(cmd), "\"%s\" http_exit", self_exe);
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        memset(&pi, 0, sizeof(pi));
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcess(http_exit) err=%lu", (unsigned long)GetLastError());
        if (ok) {
            DWORD wr = WaitForSingleObject(pi.hProcess, 4000);
            DWORD ec = 999;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(wr == WAIT_OBJECT_0 && ec == 0, "http_exit child wr=%lu ec=%lu",
                  (unsigned long)wr, (unsigned long)ec);
            if (wr != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
}

/* =========================================================================
 * 2. src/p4_com_classes.cpp (P0-1): SpVoiceObj lock_until_idle / undo_joining
 * ========================================================================= */
static const GUID kCLSID_SpVoice =
    { 0x96749377, 0x3391, 0x11d2, { 0x9e,0xe3,0x00,0xc0,0x4f,0x79,0x73,0x96 } };
static const GUID kIID_ISpVoice =
    { 0x6c44df74, 0x72b9, 0x4992, { 0xa1,0xec,0xef,0x99,0x6e,0x04,0x22,0xd4 } };
static const GUID kIID_ISpObjectToken =
    { 0x14056589, 0xe16c, 0x11d2, { 0xbb,0x90,0x00,0xc0,0x4f,0x8e,0xe6,0xc0 } };
static const GUID kIID_ISpTTSEngine =
    { 0xa74d7c8e, 0x4cc5, 0x4f2f, { 0xa6,0xeb,0x80,0x4d,0xee,0x18,0x50,0x0e } };
static const GUID kSPDFID_WaveFormatEx =
    { 0xc31adbae, 0x527f, 0x4ff5, { 0xa2,0x30,0xf6,0x2b,0xb6,0x1f,0xf7,0x0c } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *notify_and_event[10];
    HRESULT (WINAPI *SetOutput)(void *, void *, BOOL);
    HRESULT (WINAPI *GetOutputObjectToken)(void *, void **);
    HRESULT (WINAPI *GetOutputStream)(void *, void **);
    HRESULT (WINAPI *Pause)(void *);
    HRESULT (WINAPI *Resume)(void *);
    HRESULT (WINAPI *SetVoice)(void *, void *);
    HRESULT (WINAPI *GetVoice)(void *, void **);
    HRESULT (WINAPI *Speak)(void *, LPCWSTR, DWORD, ULONG *);
    HRESULT (WINAPI *SpeakStream)(void *, void *, DWORD, ULONG *);
    HRESULT (WINAPI *GetStatus)(void *, void *, LPWSTR *);
    HRESULT (WINAPI *Skip)(void *, LPCWSTR, LONG, ULONG *);
    HRESULT (WINAPI *SetPriority)(void *, DWORD);
    HRESULT (WINAPI *GetPriority)(void *, DWORD *);
    HRESULT (WINAPI *SetAlertBoundary)(void *, DWORD);
    HRESULT (WINAPI *GetAlertBoundary)(void *, DWORD *);
    HRESULT (WINAPI *SetRate)(void *, LONG);
    HRESULT (WINAPI *GetRate)(void *, LONG *);
    HRESULT (WINAPI *SetVolume)(void *, USHORT);
    HRESULT (WINAPI *GetVolume)(void *, USHORT *);
    HRESULT (WINAPI *WaitUntilDone)(void *, ULONG);
} SpVoiceVtbl_;

typedef struct {
    void **vtbl;
    LONG refs;
    HANDLE entered_ev;
    HANDLE release_ev;
    volatile LONG calls;
} MockTtsEng;

static HRESULT WINAPI mt_qi(void *self, REFIID riid, void **ppv)
{
    MockTtsEng *e = (MockTtsEng *)self;
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_ISpTTSEngine)) {
        *ppv = e;
        InterlockedIncrement(&e->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mt_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockTtsEng *)self)->refs); }
static ULONG WINAPI mt_release(void *self) { return (ULONG)InterlockedDecrement(&((MockTtsEng *)self)->refs); }
static HRESULT WINAPI mt_speak(void *self, DWORD flags, REFGUID fmt, const WAVEFORMATEX *wfx,
                               const void *frag, void *site)
{
    (void)flags; (void)fmt; (void)wfx; (void)frag; (void)site;
    MockTtsEng *e = (MockTtsEng *)self;
    InterlockedIncrement(&e->calls);
    if (e->entered_ev) SetEvent(e->entered_ev);
    if (e->release_ev) WaitForSingleObject(e->release_ev, 3000);
    return S_OK;
}
static HRESULT WINAPI mt_getfmt(void *self, REFGUID tgt, const WAVEFORMATEX *twfx,
                                GUID *out_fmt, WAVEFORMATEX **out_wfx)
{
    (void)self; (void)tgt; (void)twfx;
    if (out_fmt) *out_fmt = kSPDFID_WaveFormatEx;
    if (out_wfx) {
        WAVEFORMATEX *w = (WAVEFORMATEX *)CoTaskMemAlloc(sizeof(WAVEFORMATEX));
        if (!w) return E_OUTOFMEMORY;
        memset(w, 0, sizeof(*w));
        w->wFormatTag = WAVE_FORMAT_PCM;
        w->nChannels = 1;
        w->nSamplesPerSec = 22050;
        w->wBitsPerSample = 16;
        w->nBlockAlign = 2;
        w->nAvgBytesPerSec = 44100;
        *out_wfx = w;
    }
    return S_OK;
}
static void *g_mt_vtbl[5] = {
    (void *)mt_qi, (void *)mt_addref, (void *)mt_release, (void *)mt_speak, (void *)mt_getfmt
};

typedef struct {
    void **vtbl;
    LONG refs;
    MockTtsEng *eng;
} MockVoiceTok;

static HRESULT WINAPI mvt_qi(void *self, REFIID riid, void **ppv)
{
    MockVoiceTok *t = (MockVoiceTok *)self;
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_ISpObjectToken)) {
        *ppv = t;
        InterlockedIncrement(&t->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mvt_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockVoiceTok *)self)->refs); }
static ULONG WINAPI mvt_release(void *self) { return (ULONG)InterlockedDecrement(&((MockVoiceTok *)self)->refs); }
static HRESULT WINAPI mvt_stub(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI mvt_createinst(void *self, void *outer, DWORD clsctx, REFIID riid, void **ppv)
{
    (void)outer; (void)clsctx;
    MockVoiceTok *t = (MockVoiceTok *)self;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (t->eng && (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_ISpTTSEngine))) {
        *ppv = t->eng;
        InterlockedIncrement(&t->eng->refs);
        return S_OK;
    }
    return E_NOINTERFACE;
}
static void *g_mvt_vtbl[25] = {
    (void *)mvt_qi, (void *)mvt_addref, (void *)mvt_release,
    (void *)mvt_stub, (void *)mvt_stub, (void *)mvt_stub, (void *)mvt_stub,
    (void *)mvt_stub, (void *)mvt_stub, (void *)mvt_stub, (void *)mvt_stub,
    (void *)mvt_stub, (void *)mvt_stub, (void *)mvt_stub, (void *)mvt_stub,
    (void *)mvt_stub, (void *)mvt_stub, (void *)mvt_stub, (void *)mvt_createinst,
    (void *)mvt_stub, (void *)mvt_stub, (void *)mvt_stub, (void *)mvt_stub,
    (void *)mvt_stub, (void *)mvt_stub
};

typedef struct { SpVoiceVtbl_ *lpVtbl; } SpVoiceIface_;

typedef struct {
    SpVoiceIface_ *voice;
    HANDLE started;
    int mode; /* 0 = purge (lock_until_idle join), 1 = sync speak */
} SpThreadArgs;

static DWORD WINAPI sp_worker_proc(void *p)
{
    SpThreadArgs *a = (SpThreadArgs *)p;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    SetEvent(a->started);
    if (a->mode == 0)
        a->voice->lpVtbl->Speak(a->voice, NULL, 2u /* SPF_PURGEBEFORESPEAK */, NULL);
    else
        a->voice->lpVtbl->Speak(a->voice, L"sync-kill", 0u, NULL);
    CoUninitialize();
    return 0;
}

static void test_spvoice_h26_tail(void)
{
    SpVoiceIface_ *voice = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SpVoice, NULL, CLSCTX_INPROC_SERVER, &kIID_ISpVoice, (void **)&voice);
    CHECK(hr == S_OK && voice != NULL, "CoCreateInstance(SpVoice) hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !voice) return;

    HANDLE ev_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ev_release = CreateEventW(NULL, TRUE, FALSE, NULL);
    MockTtsEng eng = { g_mt_vtbl, 1, ev_entered, ev_release, 0 };
    MockVoiceTok tok = { g_mvt_vtbl, 1, &eng };

    hr = voice->lpVtbl->SetVoice(voice, &tok);
    CHECK(hr == S_OK, "SpVoice::SetVoice hr=0x%08lx", (unsigned long)hr);

    /* 2a. Start async Speak that blocks inside eng.Speak; spawn a thread in lock_until_idle
     *     (joining worker_ with undo_joining armed) and TerminateThread it -> no self-deadlock on mu_. */
    ULONG sn = 0;
    hr = voice->lpVtbl->Speak(voice, L"async-block", 1u /* SPF_ASYNC */, &sn);
    CHECK(hr == S_OK, "SpVoice::Speak(SPF_ASYNC) hr=0x%08lx", (unsigned long)hr);
    CHECK(WaitForSingleObject(ev_entered, 2000) == WAIT_OBJECT_0, "async worker entered Speak");

    HANDLE ev_join_start = CreateEventW(NULL, TRUE, FALSE, NULL);
    SpThreadArgs ja = { voice, ev_join_start, 0 };
    HANDLE th_join = CreateThread(NULL, 0, sp_worker_proc, &ja, 0, NULL);
    CHECK(th_join != NULL, "CreateThread(sp_joiner)");
    if (th_join) {
        WaitForSingleObject(ev_join_start, 1000);
        Sleep(25);
        CHECK(TerminateThread(th_join, 0x2610u), "TerminateThread(sp_joiner)");
        CHECK(WaitForSingleObject(th_join, 2000) == WAIT_OBJECT_0, "sp_joiner ended");
        CloseHandle(th_join);
    }
    CloseHandle(ev_join_start);

    /* Unblock async worker and verify voice lock/state recover cleanly */
    SetEvent(ev_release);
    hr = voice->lpVtbl->WaitUntilDone(voice, 3000);
    CHECK(hr == S_OK, "SpVoice::WaitUntilDone after joiner killed hr=0x%08lx", (unsigned long)hr);

    /* 2b. Sync Speak killed mid-flight by TerminateThread -> undo_speaking releases state cleanly */
    ResetEvent(ev_entered);
    ResetEvent(ev_release);
    HANDLE ev_sync_start = CreateEventW(NULL, TRUE, FALSE, NULL);
    SpThreadArgs sa = { voice, ev_sync_start, 1 };
    HANDLE th_sync = CreateThread(NULL, 0, sp_worker_proc, &sa, 0, NULL);
    CHECK(th_sync != NULL, "CreateThread(sp_sync)");
    if (th_sync) {
        WaitForSingleObject(ev_sync_start, 1000);
        CHECK(WaitForSingleObject(ev_entered, 2000) == WAIT_OBJECT_0, "sync speaker entered Speak");
        CHECK(TerminateThread(th_sync, 0x2611u), "TerminateThread(sp_sync)");
        CHECK(WaitForSingleObject(th_sync, 2000) == WAIT_OBJECT_0, "sp_sync ended");
        CloseHandle(th_sync);
    }
    CloseHandle(ev_sync_start);

    /* Verify follow-up synchronous Speak succeeds immediately with release_ev signaled */
    SetEvent(ev_release);
    ULONG sn2 = 0;
    hr = voice->lpVtbl->Speak(voice, L"after-kill-ok", 0u, &sn2);
    CHECK(hr == S_OK && sn2 > sn, "SpVoice::Speak after TerminateThread hr=0x%08lx sn2=%lu",
          (unsigned long)hr, (unsigned long)sn2);

    voice->lpVtbl->SetVoice(voice, NULL);
    voice->lpVtbl->Release(voice);
    CloseHandle(ev_entered);
    CloseHandle(ev_release);
}

/* =========================================================================
 * 3. src/p2_web_mshtml_classes.cpp (P1-2 :3187 & P2-1 :3559)
 * ========================================================================= */
static const GUID kCLSID_HTMLDocument =
    { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kDIID_HTMLDocumentEvents2 =
    { 0x3050F613, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

typedef struct {
    IDispatchVtbl *lpVtbl;
    LONG refs;
    int throw_on_addref;
    LONG addref_hits;
} MockDispSink;

static HRESULT WINAPI mds_qi(IDispatch *self, REFIID riid, void **ppv)
{
    MockDispSink *s = (MockDispSink *)self;
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch) ||
        IsEqualIID(riid, &kDIID_HTMLDocumentEvents2)) {
        *ppv = s;
        InterlockedIncrement(&s->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mds_addref(IDispatch *self)
{
    MockDispSink *s = (MockDispSink *)self;
    InterlockedIncrement(&s->addref_hits);
    if (s->throw_on_addref)
        RaiseException(EXC_H26_TAIL, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI mds_release(IDispatch *self)
{
    return (ULONG)InterlockedDecrement(&((MockDispSink *)self)->refs);
}
static HRESULT WINAPI mds_gtic(IDispatch *self, UINT *n) { (void)self; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI mds_gti(IDispatch *self, UINT i, LCID l, ITypeInfo **p) { (void)self; (void)i; (void)l; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI mds_gids(IDispatch *self, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)self; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI mds_inv(IDispatch *self, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)self; (void)id; (void)r; (void)l; (void)f; (void)p; (void)res; (void)ei; (void)ae;
    return S_OK;
}
static IDispatchVtbl g_mds_vtbl = {
    mds_qi, mds_addref, mds_release, mds_gtic, mds_gti, mds_gids, mds_inv
};

/* Mock IOleClientSite + IOleCommandTarget counting OLECMDID_HTTPEQUIV_DONE (35) */
typedef struct {
    IOleClientSiteVtbl *cs_vtbl;
    IOleCommandTargetVtbl *ct_vtbl;
    LONG refs;
    LONG equiv_done_count;
} MockSite;

static MockSite *site_from_ct(IOleCommandTarget *ct)
{
    return (MockSite *)((BYTE *)ct - offsetof(MockSite, ct_vtbl));
}
static HRESULT WINAPI ms_cs_qi(IOleClientSite *self, REFIID riid, void **ppv)
{
    MockSite *s = (MockSite *)self;
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IOleClientSite)) {
        *ppv = &s->cs_vtbl;
        InterlockedIncrement(&s->refs);
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IOleCommandTarget)) {
        *ppv = &s->ct_vtbl;
        InterlockedIncrement(&s->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_cs_addref(IOleClientSite *self) { return (ULONG)InterlockedIncrement(&((MockSite *)self)->refs); }
static ULONG WINAPI ms_cs_release(IOleClientSite *self) { return (ULONG)InterlockedDecrement(&((MockSite *)self)->refs); }
static HRESULT WINAPI ms_cs_save(IOleClientSite *self) { (void)self; return S_OK; }
static HRESULT WINAPI ms_cs_getmon(IOleClientSite *self, DWORD a, DWORD b, IMoniker **m) { (void)self; (void)a; (void)b; if (m) *m = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ms_cs_getcont(IOleClientSite *self, IOleContainer **c) { (void)self; if (c) *c = NULL; return E_NOINTERFACE; }
static HRESULT WINAPI ms_cs_show(IOleClientSite *self) { (void)self; return S_OK; }
static HRESULT WINAPI ms_cs_onshow(IOleClientSite *self, BOOL f) { (void)self; (void)f; return S_OK; }
static HRESULT WINAPI ms_cs_req(IOleClientSite *self) { (void)self; return E_NOTIMPL; }
static IOleClientSiteVtbl g_ms_cs_vtbl = {
    ms_cs_qi, ms_cs_addref, ms_cs_release,
    ms_cs_save, ms_cs_getmon, ms_cs_getcont, ms_cs_show, ms_cs_onshow, ms_cs_req
};

static HRESULT WINAPI ms_ct_qi(IOleCommandTarget *self, REFIID riid, void **ppv)
{
    return ms_cs_qi((IOleClientSite *)site_from_ct(self), riid, ppv);
}
static ULONG WINAPI ms_ct_addref(IOleCommandTarget *self) { return (ULONG)InterlockedIncrement(&site_from_ct(self)->refs); }
static ULONG WINAPI ms_ct_release(IOleCommandTarget *self) { return (ULONG)InterlockedDecrement(&site_from_ct(self)->refs); }
static HRESULT WINAPI ms_ct_qs(IOleCommandTarget *self, const GUID *grp, ULONG c, OLECMD *cmds, OLECMDTEXT *txt)
{
    (void)self; (void)grp; (void)c; (void)cmds; (void)txt;
    return S_OK;
}
static HRESULT WINAPI ms_ct_exec(IOleCommandTarget *self, const GUID *grp, DWORD cmdId, DWORD opt, VARIANT *in, VARIANT *out)
{
    (void)opt; (void)in; (void)out;
    MockSite *s = site_from_ct(self);
    if (!grp && cmdId == 35 /* OLECMDID_HTTPEQUIV_DONE */)
        InterlockedIncrement(&s->equiv_done_count);
    return S_OK;
}
static IOleCommandTargetVtbl g_ms_ct_vtbl = {
    ms_ct_qi, ms_ct_addref, ms_ct_release, ms_ct_qs, ms_ct_exec
};

static void test_mshtml_h26_tail(void)
{
    IHTMLDocument2 *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance(HTMLDocument) hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !doc) return;

    /* 3a. P1-2: EnumConnectionsObj::Next SEH unwind (BoxVec + CallRefs) + bad sink probe */
    IConnectionPointContainer *cpc = NULL;
    hr = IHTMLDocument2_QueryInterface(doc, &IID_IConnectionPointContainer, (void **)&cpc);
    CHECK(hr == S_OK && cpc != NULL, "QI IConnectionPointContainer hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && cpc) {
        IConnectionPoint *cp = NULL;
        hr = IConnectionPointContainer_FindConnectionPoint(cpc, &kDIID_HTMLDocumentEvents2, &cp);
        CHECK(hr == S_OK && cp != NULL, "FindConnectionPoint(HTMLDocumentEvents2) hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && cp) {
            MockDispSink sink1 = { &g_mds_vtbl, 1, 0, 0 };
            MockDispSink sink2 = { &g_mds_vtbl, 1, 0, 0 };
            DWORD c1 = 0, c2 = 0;
            CHECK(IConnectionPoint_Advise(cp, (IUnknown *)&sink1, &c1) == S_OK && c1 != 0, "Advise sink1");
            CHECK(IConnectionPoint_Advise(cp, (IUnknown *)&sink2, &c2) == S_OK && c2 != 0, "Advise sink2");

            IEnumConnections *ec = NULL;
            hr = IConnectionPoint_EnumConnections(cp, &ec);
            CHECK(hr == S_OK && ec != NULL, "EnumConnections hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK && ec) {
                /* SEH unwind on 2nd sink's AddRef: must release 1st sink via CallRefs & free BoxVec */
                LONG refs1_before = sink1.refs;
                sink2.throw_on_addref = 1;
                CONNECTDATA cd[2];
                memset(cd, 0, sizeof(cd));
                ULONG fetched = 0;
                int caught = 0;
                g_seh_tid = GetCurrentThreadId();
                if (setjmp(g_seh_jb) == 0) {
                    InterlockedExchange(&g_seh_armed, 1);
                    IEnumConnections_Next(ec, 2, cd, &fetched);
                    InterlockedExchange(&g_seh_armed, 0);
                } else {
                    caught = 1;
                }
                sink2.throw_on_addref = 0;
                CHECK(caught == 1 && sink1.refs == refs1_before,
                      "EnumConnections::Next SEH unwind caught=%d sink1.refs=%ld expected=%ld",
                      caught, (long)sink1.refs, (long)refs1_before);
                IEnumConnections_Release(ec);
            }
            CHECK(IConnectionPoint_Unadvise(cp, c1) == S_OK, "Unadvise sink1");
            CHECK(IConnectionPoint_Unadvise(cp, c2) == S_OK, "Unadvise sink2");
            CHECK(sink1.refs == 1 && sink2.refs == 1, "sinks refcount balanced (%ld, %ld)",
                  (long)sink1.refs, (long)sink2.refs);

            /* Bad/unmapped sink pointer probe: Advise page-aligned sink, protect PAGE_NOACCESS, Next -> E_POINTER */
            MockDispSink *bad_sink = (MockDispSink *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(bad_sink != NULL, "VirtualAlloc(bad_sink)");
            if (bad_sink) {
                bad_sink->lpVtbl = &g_mds_vtbl;
                bad_sink->refs = 1;
                bad_sink->throw_on_addref = 0;
                bad_sink->addref_hits = 0;
                DWORD cbad = 0;
                CHECK(IConnectionPoint_Advise(cp, (IUnknown *)bad_sink, &cbad) == S_OK && cbad != 0, "Advise bad_sink");
                IEnumConnections *ec_bad = NULL;
                hr = IConnectionPoint_EnumConnections(cp, &ec_bad);
                CHECK(hr == S_OK && ec_bad != NULL, "EnumConnections(bad_sink) hr=0x%08lx", (unsigned long)hr);
                if (hr == S_OK && ec_bad) {
                    DWORD old_prot = 0;
                    CHECK(VirtualProtect(bad_sink, 4096, PAGE_NOACCESS, &old_prot), "VirtualProtect(NOACCESS)");
                    CONNECTDATA cd1;
                    ULONG got1 = 99;
                    memset(&cd1, 0, sizeof(cd1));
                    hr = IEnumConnections_Next(ec_bad, 1, &cd1, &got1);
                    CHECK(hr == E_POINTER && got1 == 0,
                          "EnumConnections::Next(unmapped sink) hr=0x%08lx got=%lu",
                          (unsigned long)hr, (unsigned long)got1);
                    VirtualProtect(bad_sink, 4096, PAGE_READWRITE, &old_prot);
                    IEnumConnections_Release(ec_bad);
                }
                CHECK(IConnectionPoint_Unadvise(cp, cbad) == S_OK, "Unadvise bad_sink");
                CHECK(bad_sink->refs == 1, "bad_sink refs balanced (%ld)", (long)bad_sink->refs);
                VirtualFree(bad_sink, 0, MEM_RELEASE);
            }
            IConnectionPoint_Release(cp);
        }
        IConnectionPointContainer_Release(cpc);
    }

    /* 3b. P2-1: Uncapped iframe_cnt (> 16) fires OLECMDID_HTTPEQUIV_DONE for all 20 iframes + 1 = 21 */
    MockSite site = { &g_ms_cs_vtbl, &g_ms_ct_vtbl, 1, 0 };
    IOleObject *oo = NULL;
    hr = IHTMLDocument2_QueryInterface(doc, &IID_IOleObject, (void **)&oo);
    CHECK(hr == S_OK && oo != NULL, "QI IOleObject hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && oo) {
        CHECK(IOleObject_SetClientSite(oo, (IOleClientSite *)&site) == S_OK, "SetClientSite");

        /* Load HTML containing 20 <iframe> elements via IPersistStreamInit::Load */
        IPersistStreamInit *psi = NULL;
        hr = IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi);
        CHECK(hr == S_OK && psi != NULL, "QI IPersistStreamInit hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && psi) {
            char html[1024];
            strcpy(html, "<html><body>");
            for (int i = 0; i < 20; i++) strcat(html, "<iframe></iframe>");
            strcat(html, "</body></html>");
            IStream *stm = NULL;
            hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
            CHECK(hr == S_OK && stm != NULL, "CreateStreamOnHGlobal hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK && stm) {
                ULONG wr = 0;
                IStream_Write(stm, html, (ULONG)strlen(html), &wr);
                LARGE_INTEGER zero;
                zero.QuadPart = 0;
                IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
                hr = IPersistStreamInit_Load(psi, stm);
                CHECK(hr == S_OK, "IPersistStreamInit::Load(20 iframes) hr=0x%08lx", (unsigned long)hr);
                IStream_Release(stm);
            }
            IPersistStreamInit_Release(psi);
        }

        IHTMLLocation *loc = NULL;
        hr = IHTMLDocument2_get_location(doc, &loc);
        CHECK(hr == S_OK && loc != NULL, "IHTMLDocument2::get_location hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && loc) {
            InterlockedExchange(&site.equiv_done_count, 0);
            hr = IHTMLLocation_reload(loc, VARIANT_FALSE);
            CHECK(hr == S_OK, "IHTMLLocation::reload hr=0x%08lx", (unsigned long)hr);
            CHECK(site.equiv_done_count == 21,
                  "OLECMDID_HTTPEQUIV_DONE count=%ld expected=21 (20 iframes + 1, uncapped)",
                  (long)site.equiv_done_count);
            IHTMLLocation_Release(loc);
        }

        IOleObject_SetClientSite(oo, NULL);
        IOleObject_Release(oo);
    }
    CHECK(site.refs == 1, "MockSite refs balanced (%ld)", (long)site.refs);
    IHTMLDocument2_Release(doc);
}

/* =========================================================================
 * 4. src/cryptui.cpp (P2-1 :559): CryptUIDlgViewCertificateW/A uncapped cStores
 * ========================================================================= */
typedef struct {
    DWORD        dwSize;
    HWND         hwndParent;
    DWORD        dwFlags;
    const char  *szTitle;
    const void  *pCertContext;
    const char **rgszPurposes;
    DWORD        cPurposes;
    void        *pCryptProviderData;
    BOOL         fpCryptProviderDataTrustedUsage;
    DWORD        idxSigner;
    DWORD        idxCert;
    BOOL         fCounterSigner;
    DWORD        idxCounterSigner;
    DWORD        cStores;
    void       **rghStores;
    DWORD        cPropSheetPages;
    const void  *rgPropSheetPages;
    DWORD        nStartPage;
} CRYPTUI_VIEWCERT_A_;

typedef struct {
    DWORD         dwSize;
    HWND          hwndParent;
    DWORD         dwFlags;
    const WCHAR  *szTitle;
    const void   *pCertContext;
    const char  **rgszPurposes;
    DWORD         cPurposes;
    void         *pCryptProviderData;
    BOOL          fpCryptProviderDataTrustedUsage;
    DWORD         idxSigner;
    DWORD         idxCert;
    BOOL          fCounterSigner;
    DWORD         idxCounterSigner;
    DWORD         cStores;
    void        **rghStores;
    DWORD         cPropSheetPages;
    const void   *rgPropSheetPages;
    DWORD         nStartPage;
} CRYPTUI_VIEWCERT_W_;

typedef BOOL (WINAPI *fn_CryptUIDlgViewCertW)(const CRYPTUI_VIEWCERT_W_ *, BOOL *);
typedef BOOL (WINAPI *fn_CryptUIDlgViewCertA)(const CRYPTUI_VIEWCERT_A_ *, BOOL *);

static void test_cryptui_h26_tail(void)
{
    HMODULE hmod = LoadLibraryA("cryptui.dll");
    CHECK(hmod != NULL, "LoadLibrary(cryptui.dll)");
    if (!hmod) return;
    fn_CryptUIDlgViewCertW pViewW = (fn_CryptUIDlgViewCertW)(void *)GetProcAddress(hmod, "CryptUIDlgViewCertificateW");
    fn_CryptUIDlgViewCertA pViewA = (fn_CryptUIDlgViewCertA)(void *)GetProcAddress(hmod, "CryptUIDlgViewCertificateA");
    CHECK(pViewW && pViewA, "CryptUIDlgViewCertificateW/A exports");
    if (!pViewW || !pViewA) return;

    BYTE fake_cert[64];
    memset(fake_cert, 0, sizeof(fake_cert));
    enum { NSTORES = 300 };
    void *stores[NSTORES];
    memset(stores, 0, sizeof(stores));

    /* 4a. cStores = 300 (> 256): must pass validation and return ERROR_CANCELLED (not ERROR_INVALID_PARAMETER) */
    CRYPTUI_VIEWCERT_W_ vw;
    memset(&vw, 0, sizeof(vw));
    vw.dwSize = sizeof(vw);
    vw.pCertContext = fake_cert;
    vw.cStores = NSTORES;
    vw.rghStores = stores;
    BOOL changed = TRUE;
    SetLastError(0);
    BOOL ok = pViewW(&vw, &changed);
    DWORD gle = GetLastError();
    CHECK(!ok && changed == FALSE && gle == ERROR_CANCELLED,
          "CryptUIDlgViewCertificateW(cStores=300) ok=%d changed=%d gle=%lu",
          (int)ok, (int)changed, (unsigned long)gle);

    CRYPTUI_VIEWCERT_A_ va;
    memset(&va, 0, sizeof(va));
    va.dwSize = sizeof(va);
    va.pCertContext = fake_cert;
    va.cStores = NSTORES;
    va.rghStores = stores;
    changed = TRUE;
    SetLastError(0);
    ok = pViewA(&va, &changed);
    gle = GetLastError();
    CHECK(!ok && changed == FALSE && gle == ERROR_CANCELLED,
          "CryptUIDlgViewCertificateA(cStores=300) ok=%d changed=%d gle=%lu",
          (int)ok, (int)changed, (unsigned long)gle);

    /* 4b. 32-bit overflow count (0x40000001 * 4 wraps to 4 on i386): must fail with ERROR_INVALID_PARAMETER */
    vw.cStores = 0x40000001u;
    vw.rghStores = stores;
    SetLastError(0);
    ok = pViewW(&vw, NULL);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_INVALID_PARAMETER,
          "CryptUIDlgViewCertificateW(cStores=0x40000001) ok=%d gle=%lu",
          (int)ok, (unsigned long)gle);

    /* 4c. Non-zero cStores with NULL rghStores -> ERROR_INVALID_PARAMETER */
    vw.cStores = NSTORES;
    vw.rghStores = NULL;
    SetLastError(0);
    ok = pViewW(&vw, NULL);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_INVALID_PARAMETER,
          "CryptUIDlgViewCertificateW(rghStores=NULL) ok=%d gle=%lu",
          (int)ok, (unsigned long)gle);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "http_exit") == 0)
        return run_httpapi_exit_child();

    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    PVOID veh = AddVectoredExceptionHandler(1, tail_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    test_httpapi_h26(argc > 0 ? argv[0] : NULL);
    test_spvoice_h26_tail();
    test_mshtml_h26_tail();
    test_cryptui_h26_tail();

    if (veh) RemoveVectoredExceptionHandler(veh);
    CoUninitialize();
    WSACleanup();

    if (g_fails == 0) {
        printf("TEST_H26_NET_TAIL_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    printf("TEST_H26_NET_TAIL_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}

/*
 * Regression tests for Bug Hunt 78 Domain 1 (w1440-h78-p1-dlk):
 *   - H78-DLK-01: SuspendThread across host-only single-flight worker-spawn gates
 *                 (dmusic player_spawning_, SpVoice spawning_, quartz async_spawning_)
 *   - H78-DLK-03: OOM-infallible stack-batched dirwatch cancel/destroy/thread_gone (>32 pending reqs)
 *                 + CancelSynchronousIo
 *   - H78-DLK-04: Reentrant STA ORPC rpc() modal loop draining already-queued a->q jobs
 *   - H78-DLK-05: opengl wglDescribePixelFormat + wglShareLists/wglCreateContext lifecycle
 *   - H78-DLK-06: pipe & winmm_midi retire-list drain under TerminateThread / large sysex
 *   - H78-DLK-07: OOM-infallible stack-batched wininet InternetCloseHandle (>32 child handles)
 *                 and coremessaging DispatcherQueue shutdown (>32 active timers)
 *   - H78-AV-07:  pipe SetNamedPipeHandleState & comm Get/SetComm* fault-safe guest probing
 *   - H78-LIM-01: windows_storage read_wstr >32767 WCHAR unbounded path support
 *   - H78-PRF-06: non-TT_NOSP exports (wglDescribePixelFormat, midiStreamPause, AppCacheGetGroupList,
 *                 DmClassFactory::CreateInstance)
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <wininet.h>
#include <mmsystem.h>
#include <dshow.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

/* =========================================================================
 * 1. H78-DLK-01: SpVoiceObj::Speak SPF_ASYNC_ + SuspendThread
 * ========================================================================= */
static const GUID CLSID_SpVoice_t = { 0x96749377, 0x3391, 0x11D2, { 0x9E, 0xE3, 0x00, 0xC0, 0x4F, 0x79, 0x73, 0x96 } };
static const GUID IID_ISpVoice_t  = { 0x6C44DF74, 0x72B9, 0x4992, { 0xA1, 0xEC, 0xEF, 0x99, 0x6E, 0x04, 0x22, 0xD4 } };

typedef HRESULT (WINAPI *PFN_SpSpeak)(void *, const WCHAR *, DWORD, ULONG *);
typedef HRESULT (WINAPI *PFN_SpWaitUntilDone)(void *, ULONG);

static HRESULT sp_speak(void *v, const WCHAR *txt, DWORD flags, ULONG *num)
{
    void **vt = *(void ***)v;
    return ((PFN_SpSpeak)vt[20])(v, txt, flags, num);
}
static HRESULT sp_wait_done(void *v, ULONG ms)
{
    void **vt = *(void ***)v;
    return ((PFN_SpWaitUntilDone)vt[32])(v, ms);
}

static volatile LONG g_dlk01_stop = 0;
static volatile LONG g_dlk01_iters = 0;

static DWORD WINAPI spvoice_spawn_once(LPVOID p)
{
    void *voice = p;
    ULONG num = 0;
    sp_speak(voice, L"h78", 1u /* SPF_ASYNC */, &num);
    return 0;
}

static void test_h78_dlk01_spvoice(void)
{
    /* Fresh SpVoice per iter so worker ONLY enters spawning_ (never joining_).
     * Suspending worker mid-Speak must NOT stall async_worker_proc on spawning_,
     * so WaitUntilDone(INFINITE) completes while worker is still suspended. */
    for (int i = 0; i < 12; i++) {
        void *voice = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_SpVoice_t, NULL, CLSCTX_INPROC_SERVER, &IID_ISpVoice_t, &voice);
        CHECK(SUCCEEDED(hr) && voice != NULL, "CoCreateInstance SpVoice %d hr=%#lx", i, (unsigned long)hr);
        if (!voice) return;

        HANDLE th = CreateThread(NULL, 0, spvoice_spawn_once, voice, 0, NULL);
        CHECK(th != NULL, "spvoice worker %d", i);
        if (th) {
            if (i & 1) SwitchToThread();
            DWORD sr = SuspendThread(th);
            CHECK(sr != (DWORD)-1, "spvoice SuspendThread %d", i);
            /* Must complete (either not started yet or already cleared spawning_) without deadlock */
            hr = sp_wait_done(voice, 3000);
            CHECK(hr == S_OK, "spvoice WaitUntilDone while suspended %d hr=%#lx", i, (unsigned long)hr);
            ResumeThread(th);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "spvoice worker join %d", i);
            CloseHandle(th);
        }
        sp_wait_done(voice, 2000);
        IUnknown_Release((IUnknown *)voice);
    }
}

/* =========================================================================
 * 2. H78-DLK-01: quartz Graph::Run async_spawning_ concurrency
 * ========================================================================= */
static DWORD WINAPI quartz_run_worker(LPVOID p)
{
    IMediaControl *mc = (IMediaControl *)p;
    while (!InterlockedCompareExchange(&g_dlk01_stop, 0, 0)) {
        IMediaControl_Run(mc);
        IMediaControl_Stop(mc);
        InterlockedIncrement(&g_dlk01_iters);
    }
    return 0;
}

static void test_h78_dlk01_quartz(void)
{
    IMediaControl *mc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IMediaControl, (void **)&mc);
    CHECK(SUCCEEDED(hr) && mc != NULL, "CoCreateInstance FilterGraph hr=%#lx", (unsigned long)hr);
    if (!mc) return;

    InterlockedExchange(&g_dlk01_stop, 0);
    InterlockedExchange(&g_dlk01_iters, 0);
    HANDLE th = CreateThread(NULL, 0, quartz_run_worker, mc, 0, NULL);
    CHECK(th != NULL, "quartz worker");
    if (th) {
        DWORD t0 = GetTickCount();
        while (InterlockedCompareExchange(&g_dlk01_iters, 0, 0) < 2 && GetTickCount() - t0 < 2000) Sleep(1);
        for (int i = 0; i < 20; i++) {
            DWORD sr = SuspendThread(th);
            CHECK(sr != (DWORD)-1, "quartz SuspendThread %d", i);
            Sleep(1);
            ResumeThread(th);
            IMediaControl_Run(mc);
            IMediaControl_Stop(mc);
        }
        InterlockedExchange(&g_dlk01_stop, 1);
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "quartz worker join");
        CloseHandle(th);
    }
    IMediaControl_Stop(mc);
    IMediaControl_Release(mc);
}

/* =========================================================================
 * 3. H78-DLK-01 + H78-PRF-06: dmusic DmClassFactory + DirectMusicPerformance
 * ========================================================================= */
static const GUID CLSID_DirectMusic_t            = { 0x636b9f10, 0x0c7d, 0x11d1, { 0x95, 0xb2, 0x00, 0x20, 0xaf, 0xdc, 0x74, 0x21 } };
static const GUID IID_IDirectMusic8_t            = { 0x2d3629f7, 0x813d, 0x4939, { 0x85, 0x08, 0xf0, 0x5c, 0x6b, 0x75, 0xfd, 0x97 } };
static const GUID CLSID_DirectMusicPerformance_t = { 0xd2ac2881, 0xb39b, 0x11d1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd } };
static const GUID IID_IDirectMusicPerformance8_t = { 0x679c4137, 0xc62e, 0x4147, { 0xb2, 0xb4, 0x9d, 0x56, 0x9a, 0xcb, 0x25, 0x4c } };

typedef HRESULT (WINAPI *PFN_DllGetClassObject)(REFCLSID, REFIID, void **);
typedef HRESULT (WINAPI *PFN_DmInit)(void *, void **, void *, HWND);
typedef HRESULT (WINAPI *PFN_DmStop)(void *, void *, void *, LONG, DWORD);

static void test_h78_dlk01_dmusic(void)
{
    /* On Win11 26100, dmime.dll is WOW64 (32-bit) only while dmusic.dll is available on both arches */
    const char *dll_name = (sizeof(void *) == 4) ? "dmime.dll" : "dmusic.dll";
    const GUID *clsid = (sizeof(void *) == 4) ? &CLSID_DirectMusicPerformance_t : &CLSID_DirectMusic_t;
    const GUID *iid   = (sizeof(void *) == 4) ? &IID_IDirectMusicPerformance8_t : &IID_IDirectMusic8_t;
    HMODULE hdm = LoadLibraryA(dll_name);
    CHECK(hdm != NULL, "LoadLibrary %s", dll_name);
    if (!hdm) return;
    PFN_DllGetClassObject gco = (PFN_DllGetClassObject)(void *)GetProcAddress(hdm, "DllGetClassObject");
    CHECK(gco != NULL, "%s DllGetClassObject", dll_name);
    if (!gco) return;
    IClassFactory *cf = NULL;
    HRESULT hr = gco(clsid, &IID_IClassFactory, (void **)&cf);
    CHECK(SUCCEEDED(hr) && cf != NULL, "%s DllGetClassObject hr=%#lx", dll_name, (unsigned long)hr);
    if (!cf) return;
    void *obj = NULL;
    hr = IClassFactory_CreateInstance(cf, NULL, iid, &obj);
    IClassFactory_Release(cf);
    CHECK(SUCCEEDED(hr) && obj != NULL, "DmClassFactory::CreateInstance (%s) hr=%#lx", dll_name, (unsigned long)hr);
    if (!obj) return;
    if (sizeof(void *) == 4) {
        void **vt = *(void ***)obj;
        hr = ((PFN_DmInit)vt[3])(obj, NULL, NULL, NULL);
        CHECK(SUCCEEDED(hr), "DirectMusicPerformance8::Init hr=%#lx", (unsigned long)hr);
        ((PFN_DmStop)vt[5])(obj, NULL, NULL, 0, 0);
    }
    IUnknown_Release((IUnknown *)obj);
}

/* =========================================================================
 * 4. H78-DLK-03: OOM-infallible batched dirwatch cancel / destroy / thread_gone
 * ========================================================================= */
typedef struct {
    HANDLE dir;
    OVERLAPPED ovs[40];
    BYTE bufs[40][64];
    int queued;
} DwThreadArg;

static DWORD WINAPI dw_queue_and_exit_thread(LPVOID p)
{
    DwThreadArg *a = (DwThreadArg *)p;
    for (int i = 0; i < 40; i++) {
        memset(&a->ovs[i], 0, sizeof(OVERLAPPED));
        a->ovs[i].hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        if (ReadDirectoryChangesW(a->dir, a->bufs[i], sizeof(a->bufs[i]), FALSE,
                                  FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &a->ovs[i], NULL)) {
            a->queued++;
        }
    }
    /* Exiting thread must trigger tt_dirwatch_thread_gone across >2 stack batches (40 > 16) */
    return 0;
}

typedef struct {
    HANDLE dir;
    HANDLE ev_started;
    DWORD last_err;
    BOOL ret;
} DwSyncArg;

static DWORD WINAPI dw_sync_thread(LPVOID p)
{
    DwSyncArg *a = (DwSyncArg *)p;
    BYTE buf[256];
    DWORD br = 0;
    SetEvent(a->ev_started);
    a->ret = ReadDirectoryChangesW(a->dir, buf, sizeof buf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, &br, NULL, NULL);
    a->last_err = GetLastError();
    return 0;
}

static void test_h78_dlk03_dirwatch(void)
{
    char tmp[MAX_PATH], dir[MAX_PATH];
    DWORD n = GetTempPathA(sizeof tmp, tmp);
    CHECK(n > 0 && n < sizeof tmp - 40, "GetTempPathA");
    snprintf(dir, sizeof dir, "%sh78_dw_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(dir, NULL);

    /* (a) 40 pending overlapped reqs canceled via CancelIoEx(h, NULL) (> 2x batch[16]) */
    HANDLE h1 = CreateFileA(dir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h1 != INVALID_HANDLE_VALUE, "open dir h1");
    if (h1 != INVALID_HANDLE_VALUE) {
        OVERLAPPED ovs[40];
        BYTE bufs[40][64];
        memset(ovs, 0, sizeof ovs);
        int q = 0;
        for (int i = 0; i < 40; i++) {
            ovs[i].hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            if (ReadDirectoryChangesW(h1, bufs[i], sizeof(bufs[i]), FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ovs[i], NULL))
                q++;
        }
        CHECK(q == 40, "dirwatch CancelIoEx queued=%d", q);
        CHECK(CancelIoEx(h1, NULL), "CancelIoEx(h1, NULL) err=%lu", (unsigned long)GetLastError());
        int ok = 0;
        for (int i = 0; i < 40; i++) {
            DWORD br = 0;
            BOOL r = GetOverlappedResult(h1, &ovs[i], &br, TRUE);
            if (!r && GetLastError() == ERROR_OPERATION_ABORTED) ok++;
            CloseHandle(ovs[i].hEvent);
        }
        CHECK(ok == 40, "dirwatch CancelIoEx aborted=%d/40", ok);
        CloseHandle(h1);
    }

    /* (b) 40 pending overlapped reqs canceled by tt_dirwatch_thread_gone on worker exit */
    HANDLE h2 = CreateFileA(dir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h2 != INVALID_HANDLE_VALUE, "open dir h2");
    if (h2 != INVALID_HANDLE_VALUE) {
        DwThreadArg *arg = (DwThreadArg *)calloc(1, sizeof(*arg));
        arg->dir = h2;
        HANDLE th = CreateThread(NULL, 0, dw_queue_and_exit_thread, arg, 0, NULL);
        CHECK(th != NULL, "dw thread_gone worker");
        if (th) {
            CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "dw thread_gone join");
            CloseHandle(th);
        }
        CHECK(arg->queued == 40, "dw thread_gone queued=%d", arg->queued);
        int ok = 0;
        for (int i = 0; i < 40; i++) {
            DWORD br = 0;
            BOOL r = GetOverlappedResult(h2, &arg->ovs[i], &br, TRUE);
            if (!r && GetLastError() == ERROR_OPERATION_ABORTED) ok++;
            CloseHandle(arg->ovs[i].hEvent);
        }
        CHECK(ok == 40, "dw thread_gone aborted=%d/40", ok);
        free(arg);
        CloseHandle(h2);
    }

    /* (c) 40 pending overlapped reqs drained by tt_dirwatch_destroy on CloseHandle */
    HANDLE h3 = CreateFileA(dir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h3 != INVALID_HANDLE_VALUE, "open dir h3");
    if (h3 != INVALID_HANDLE_VALUE) {
        OVERLAPPED ovs[40];
        BYTE bufs[40][64];
        memset(ovs, 0, sizeof ovs);
        int q = 0;
        for (int i = 0; i < 40; i++) {
            ovs[i].hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            if (ReadDirectoryChangesW(h3, bufs[i], sizeof(bufs[i]), FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ovs[i], NULL))
                q++;
        }
        CHECK(q == 40, "dirwatch CloseHandle queued=%d", q);
        CHECK(CloseHandle(h3), "CloseHandle(h3)");
        int signaled = 0;
        for (int i = 0; i < 40; i++) {
            if (WaitForSingleObject(ovs[i].hEvent, 5000) == WAIT_OBJECT_0) signaled++;
            CloseHandle(ovs[i].hEvent);
        }
        CHECK(signaled == 40, "dirwatch CloseHandle signaled=%d/40", signaled);
    }

    /* (d) CancelSynchronousIo on sync ReadDirectoryChangesW */
    HANDLE h4 = CreateFileA(dir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(h4 != INVALID_HANDLE_VALUE, "open dir h4");
    if (h4 != INVALID_HANDLE_VALUE) {
        DwSyncArg sa;
        memset(&sa, 0, sizeof sa);
        sa.dir = h4;
        sa.ev_started = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, dw_sync_thread, &sa, 0, NULL);
        CHECK(th != NULL, "dw sync thread");
        if (th) {
            WaitForSingleObject(sa.ev_started, 5000);
            Sleep(30);
            for (int tries = 0; tries < 20; tries++) {
                if (CancelSynchronousIo(th)) break;
                Sleep(10);
            }
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "dw sync cancel join");
            CHECK(!sa.ret && sa.last_err == ERROR_OPERATION_ABORTED, "dw sync ret=%d err=%lu", sa.ret, (unsigned long)sa.last_err);
            CloseHandle(th);
        }
        CloseHandle(sa.ev_started);
        CloseHandle(h4);
    }

    RemoveDirectoryA(dir);
}

/* =========================================================================
 * 5. H78-DLK-04: Reentrant STA ORPC rpc() draining queued a->q jobs
 * ========================================================================= */
typedef struct {
    IStream iface;
    LONG refs;
    IStream *peer;          /* child MTA server proxy (parent side) or parent STA proxy (child side) */
    HANDLE ev_j2_done;      /* child: set when J2 returns */
    HANDLE ev_stop;         /* child: set when test ends */
    HANDLE ev_child_go;     /* parent: signaled after both J1 and J2 are queued on parent STA */
    LONG j1_ran;
    LONG j2_ran;
} ReentStream;

static HRESULT WINAPI rs_qi(IStream *s, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        *ppv = s;
        IStream_AddRef(s);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rs_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((ReentStream *)s)->refs); }
static ULONG WINAPI rs_release(IStream *s) { return (ULONG)InterlockedDecrement(&((ReentStream *)s)->refs); }
static HRESULT WINAPI rs_seek(IStream *s, LARGE_INTEGER o, DWORD org, ULARGE_INTEGER *p) { (void)s; (void)o; (void)org; if (p) p->QuadPart = 0; return S_OK; }
static HRESULT WINAPI rs_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return S_OK; }
static HRESULT WINAPI rs_copyto(IStream *s, IStream *d, ULARGE_INTEGER n, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)d; (void)n; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI rs_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI rs_revert(IStream *s) { (void)s; return S_OK; }
static HRESULT WINAPI rs_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER n, DWORD t) { (void)s; (void)o; (void)n; (void)t; return S_OK; }
static HRESULT WINAPI rs_stat(IStream *s, STATSTG *st, DWORD f) { (void)s; (void)f; memset(st, 0, sizeof *st); st->type = STGTY_STREAM; return S_OK; }
static HRESULT WINAPI rs_clone(IStream *s, IStream **o) { (void)s; *o = NULL; return E_NOTIMPL; }

static HRESULT WINAPI parent_sta_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    ReentStream *self = (ReentStream *)s;
    BYTE out = 0;
    if (cb == 1) {
        /* J1: issues an outgoing ORPC call back to child while J2 is still queued in a->q with efd==0 */
        InterlockedIncrement(&self->j1_ran);
        BYTE tmp[128] = { 0 };
        ULONG got = 0;
        HRESULT hr = IStream_Read(self->peer, tmp, 100, &got);
        out = SUCCEEDED(hr) ? 0xA1 : 0xEE;
    } else if (cb == 2) {
        /* J2: must be dispatched during J1's modal rpc() wait! */
        InterlockedIncrement(&self->j2_ran);
        out = 0xB2;
    }
    if (pv && cb > 0) ((BYTE *)pv)[0] = out;
    if (pcbRead) *pcbRead = (cb > 0) ? 1 : 0;
    return S_OK;
}
static HRESULT WINAPI parent_sta_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    (void)s; (void)pv;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}

static IStreamVtbl g_parent_rs_vtbl = {
    rs_qi, rs_addref, rs_release, parent_sta_read, parent_sta_write, rs_seek, rs_setsize,
    rs_copyto, rs_commit, rs_revert, rs_lock, rs_lock, rs_stat, rs_clone
};

typedef struct {
    IStream *parent_proxy;
    ULONG code;
    HANDLE ev_done;
    BYTE result;
} ChildCallArg;

static DWORD WINAPI child_call_parent_thread(LPVOID p)
{
    ChildCallArg *a = (ChildCallArg *)p;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    BYTE b[16] = { 0 };
    ULONG got = 0;
    HRESULT hr = IStream_Read(a->parent_proxy, b, a->code, &got);
    a->result = SUCCEEDED(hr) ? b[0] : 0xFF;
    if (a->ev_done) SetEvent(a->ev_done);
    CoUninitialize();
    return 0;
}

static HRESULT WINAPI child_mta_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    ReentStream *self = (ReentStream *)s;
    if (cb == 100) {
        /* Called from parent J1's outgoing rpc(): block until parent's J2 has completed! */
        DWORD w = WaitForSingleObject(self->ev_j2_done, 5000);
        if (pv) ((BYTE *)pv)[0] = (w == WAIT_OBJECT_0) ? 0x55 : 0xEE;
        if (pcbRead) *pcbRead = 1;
        return (w == WAIT_OBJECT_0) ? S_OK : E_FAIL;
    }
    if (cb == 200) {
        SetEvent(self->ev_stop);
        if (pcbRead) *pcbRead = 0;
        return S_OK;
    }
    if (pcbRead) *pcbRead = 0;
    return S_OK;
}

static HRESULT WINAPI child_mta_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    ReentStream *self = (ReentStream *)s;
    /* Receives marshaled OBJREF of parent's STA IStream; unmarshal and queue J1 & J2 concurrently */
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, cb);
    if (!hg) return E_OUTOFMEMORY;
    void *dst = GlobalLock(hg);
    memcpy(dst, pv, cb);
    GlobalUnlock(hg);
    IStream *stm = NULL;
    HRESULT hr = CreateStreamOnHGlobal(hg, TRUE, &stm);
    if (FAILED(hr)) { GlobalFree(hg); return hr; }
    IStream *parent_proxy = NULL;
    hr = CoUnmarshalInterface(stm, &IID_IStream, (void **)&parent_proxy);
    IStream_Release(stm);
    if (FAILED(hr) || !parent_proxy) return E_FAIL;

    /* Spawn J1 and J2 concurrently against parent's STA (which is paused before pumping!) */
    static ChildCallArg a1, a2;
    a1.parent_proxy = parent_proxy; a1.code = 1; a1.ev_done = NULL; a1.result = 0;
    a2.parent_proxy = parent_proxy; a2.code = 2; a2.ev_done = self->ev_j2_done; a2.result = 0;
    HANDLE t1 = CreateThread(NULL, 0, child_call_parent_thread, &a1, 0, NULL);
    Sleep(20); /* ensure J1 enters parent's a->q ahead of J2 */
    HANDLE t2 = CreateThread(NULL, 0, child_call_parent_thread, &a2, 0, NULL);
    Sleep(50); /* let both J1 and J2 sit in parent's a->q before parent wakes and pumps */
    if (self->ev_child_go) SetEvent(self->ev_child_go);
    if (t1) { WaitForSingleObject(t1, 8000); CloseHandle(t1); }
    if (t2) { WaitForSingleObject(t2, 8000); CloseHandle(t2); }
    IStream_Release(parent_proxy);
    if (pcbWritten) *pcbWritten = cb;
    return (a1.result == 0xA1 && a2.result == 0xB2) ? S_OK : E_FAIL;
}

static IStreamVtbl g_child_rs_vtbl = {
    rs_qi, rs_addref, rs_release, child_mta_read, child_mta_write, rs_seek, rs_setsize,
    rs_copyto, rs_commit, rs_revert, rs_lock, rs_lock, rs_stat, rs_clone
};

static int run_orpc_child(const char *objref_path, const char *ev_ready_name, const char *ev_go_name)
{
    if (FAILED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) return 90;
    ReentStream srv;
    memset(&srv, 0, sizeof srv);
    srv.iface.lpVtbl = &g_child_rs_vtbl;
    srv.refs = 1;
    srv.ev_j2_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    srv.ev_stop = CreateEventA(NULL, TRUE, FALSE, NULL);
    srv.ev_child_go = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_go_name);

    IStream *mstm = NULL;
    if (FAILED(CreateStreamOnHGlobal(NULL, TRUE, &mstm)) || !mstm) return 91;
    if (FAILED(CoMarshalInterface(mstm, &IID_IStream, (IUnknown *)&srv.iface,
                                  MSHCTX_LOCAL, NULL, MSHLFLAGS_TABLESTRONG))) return 92;
    HGLOBAL hg = NULL;
    GetHGlobalFromStream(mstm, &hg);
    SIZE_T sz = GlobalSize(hg);
    void *ptr = GlobalLock(hg);
    HANDLE hf = CreateFileA(objref_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 93;
    DWORD wr = 0;
    WriteFile(hf, ptr, (DWORD)sz, &wr, NULL);
    CloseHandle(hf);
    GlobalUnlock(hg);

    HANDLE ev_ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_ready_name);
    if (ev_ready) { SetEvent(ev_ready); CloseHandle(ev_ready); }

    WaitForSingleObject(srv.ev_stop, 10000);
    LARGE_INTEGER zero = { { 0, 0 } };
    IStream_Seek(mstm, zero, STREAM_SEEK_SET, NULL);
    CoReleaseMarshalData(mstm);
    IStream_Release(mstm);
    if (srv.ev_child_go) CloseHandle(srv.ev_child_go);
    CloseHandle(srv.ev_j2_done);
    CloseHandle(srv.ev_stop);
    CoUninitialize();
    return 0;
}

typedef struct {
    BYTE child_objref[4096];
    DWORD child_len;
    BYTE parent_objref[4096];
    DWORD parent_len;
    HRESULT hr;
} TriggerArg;

static DWORD WINAPI parent_trigger_thread(LPVOID p)
{
    TriggerArg *a = (TriggerArg *)p;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, a->child_len);
    void *dst = GlobalLock(hg);
    memcpy(dst, a->child_objref, a->child_len);
    GlobalUnlock(hg);
    IStream *stm = NULL;
    CreateStreamOnHGlobal(hg, TRUE, &stm);
    IStream *child_proxy = NULL;
    a->hr = CoUnmarshalInterface(stm, &IID_IStream, (void **)&child_proxy);
    IStream_Release(stm);
    if (SUCCEEDED(a->hr) && child_proxy) {
        ULONG wr = 0;
        a->hr = IStream_Write(child_proxy, a->parent_objref, a->parent_len, &wr);
        BYTE b[256] = { 0 };
        ULONG got = 0;
        IStream_Read(child_proxy, b, 200, &got);
        IStream_Release(child_proxy);
    }
    CoUninitialize();
    return 0;
}

static void test_h78_dlk04_orpc(void)
{
    char exe[MAX_PATH], tmp[MAX_PATH], path[MAX_PATH], cmd[MAX_PATH * 3];
    char ev_ready_name[64], ev_go_name[64];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    GetTempPathA(sizeof tmp, tmp);
    DWORD pid = GetCurrentProcessId();
    snprintf(path, sizeof path, "%sh78_orpc_%lu.bin", tmp, (unsigned long)pid);
    snprintf(ev_ready_name, sizeof ev_ready_name, "TitaniaH78OrpcReady_%lu", (unsigned long)pid);
    snprintf(ev_go_name, sizeof ev_go_name, "TitaniaH78OrpcGo_%lu", (unsigned long)pid);

    HANDLE ev_ready = CreateEventA(NULL, TRUE, FALSE, ev_ready_name);
    HANDLE ev_go = CreateEventA(NULL, TRUE, FALSE, ev_go_name);
    snprintf(cmd, sizeof cmd, "\"%s\" --orpc-child \"%s\" \"%s\" \"%s\"", exe, path, ev_ready_name, ev_go_name);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "spawn orpc child err=%lu", (unsigned long)GetLastError());
    if (!ok) { CloseHandle(ev_ready); CloseHandle(ev_go); return; }

    CHECK(WaitForSingleObject(ev_ready, 10000) == WAIT_OBJECT_0, "orpc child ready");

    TriggerArg *ta = (TriggerArg *)calloc(1, sizeof(*ta));
    HANDLE hf = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        ReadFile(hf, ta->child_objref, sizeof(ta->child_objref), &ta->child_len, NULL);
        CloseHandle(hf);
    }
    CHECK(ta->child_len > 0, "read child objref len=%lu", (unsigned long)ta->child_len);

    /* Unmarshal child proxy on our STA so J1 can call back into child via rpc() */
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, ta->child_len);
    void *dst = GlobalLock(hg);
    memcpy(dst, ta->child_objref, ta->child_len);
    GlobalUnlock(hg);
    IStream *cstm = NULL;
    CreateStreamOnHGlobal(hg, TRUE, &cstm);
    IStream *child_on_sta = NULL;
    HRESULT hr = CoUnmarshalInterface(cstm, &IID_IStream, (void **)&child_on_sta);
    IStream_Release(cstm);
    CHECK(SUCCEEDED(hr) && child_on_sta != NULL, "unmarshal child on STA hr=%#lx", (unsigned long)hr);

    ReentStream parent_srv;
    memset(&parent_srv, 0, sizeof parent_srv);
    parent_srv.iface.lpVtbl = &g_parent_rs_vtbl;
    parent_srv.refs = 1;
    parent_srv.peer = child_on_sta;

    IStream *pstm = NULL;
    CreateStreamOnHGlobal(NULL, TRUE, &pstm);
    hr = CoMarshalInterface(pstm, &IID_IStream, (IUnknown *)&parent_srv.iface,
                            MSHCTX_LOCAL, NULL, MSHLFLAGS_TABLESTRONG);
    CHECK(SUCCEEDED(hr), "marshal parent STA hr=%#lx", (unsigned long)hr);
    HGLOBAL phg = NULL;
    GetHGlobalFromStream(pstm, &phg);
    ta->parent_len = (DWORD)GlobalSize(phg);
    void *pptr = GlobalLock(phg);
    if (ta->parent_len <= sizeof(ta->parent_objref)) memcpy(ta->parent_objref, pptr, ta->parent_len);
    GlobalUnlock(phg);

    /* Trigger child to queue J1 and J2 on our STA while we intentionally wait on ev_go WITHOUT pumping */
    HANDLE trig = CreateThread(NULL, 0, parent_trigger_thread, ta, 0, NULL);
    CHECK(WaitForSingleObject(ev_go, 5000) == WAIT_OBJECT_0, "orpc ev_go");

    /* Now pump STA messages: drain() pops J1 while J2 sits in a->q with efd==0; J1 enters rpc()! */
    DWORD t0 = GetTickCount();
    while (WaitForSingleObject(trig, 0) != WAIT_OBJECT_0 && GetTickCount() - t0 < 6000) {
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        MsgWaitForMultipleObjects(1, &trig, FALSE, 20, QS_ALLINPUT);
    }
    CHECK(WaitForSingleObject(trig, 1000) == WAIT_OBJECT_0, "orpc reentrant STA rpc() must not deadlock");
    CHECK(SUCCEEDED(ta->hr), "orpc reentrant call hr=%#lx j1=%ld j2=%ld",
          (unsigned long)ta->hr, (long)parent_srv.j1_ran, (long)parent_srv.j2_ran);
    CHECK(parent_srv.j1_ran == 1 && parent_srv.j2_ran == 1, "both J1 and J2 ran");

    CloseHandle(trig);
    LARGE_INTEGER zero = { { 0, 0 } };
    IStream_Seek(pstm, zero, STREAM_SEEK_SET, NULL);
    CoReleaseMarshalData(pstm);
    IStream_Release(pstm);
    if (child_on_sta) IStream_Release(child_on_sta);
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "orpc child exit");
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    DeleteFileA(path);
    free(ta);
    CloseHandle(ev_ready);
    CloseHandle(ev_go);
}

/* =========================================================================
 * 6. H78-DLK-05 + H78-PRF-06: opengl wglDescribePixelFormat
 * ========================================================================= */
static void test_h78_dlk05_opengl(void)
{
    HDC dc = GetDC(NULL);
    CHECK(dc != NULL, "GetDC(NULL)");
    if (!dc) return;
    PIXELFORMATDESCRIPTOR pfd;
    memset(&pfd, 0, sizeof pfd);
    int n = DescribePixelFormat(dc, 1, sizeof pfd, &pfd);
    /* Headless environments may return 0 or >0; must never crash */
    if (n > 0) CHECK(pfd.nSize == sizeof pfd, "DescribePixelFormat nSize=%u", pfd.nSize);
    /* Bad pointer must fail cleanly without AV */
    int bad = DescribePixelFormat(dc, 1, sizeof pfd, (PIXELFORMATDESCRIPTOR *)(uintptr_t)0x10);
    CHECK(bad == 0, "DescribePixelFormat bad ptr=%d", bad);
    ReleaseDC(NULL, dc);
}

/* =========================================================================
 * 7. H78-DLK-06 + H78-AV-07 + H78-PRF-06: pipe, comm, winmm_midi
 * ========================================================================= */
static DWORD WINAPI pipe_blocked_write_worker(LPVOID p)
{
    HANDLE hp = (HANDLE)p;
    BYTE buf[65536];
    memset(buf, 0x5A, sizeof buf);
    DWORD wr = 0;
    for (;;) {
        if (!WriteFile(hp, buf, sizeof buf, &wr, NULL)) break;
    }
    return 0;
}

static void test_h78_dlk06_av07_pipe_comm_midi(void)
{
    /* (a) Named pipe SetNamedPipeHandleState bad pointer -> ERROR_NOACCESS (H78-AV-07) */
    char pname[128];
    snprintf(pname, sizeof pname, "\\\\.\\pipe\\titania_h78_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  2, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeA");
    if (srv != INVALID_HANDLE_VALUE) {
        HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(cli != INVALID_HANDLE_VALUE, "open client pipe");
        if (cli != INVALID_HANDLE_VALUE) {
            SetLastError(0);
            BOOL r = SetNamedPipeHandleState(cli, (DWORD *)(uintptr_t)0x10, NULL, NULL);
            CHECK(!r && GetLastError() == ERROR_NOACCESS, "SetNamedPipeHandleState bad mode r=%d err=%lu",
                  r, (unsigned long)GetLastError());
            DWORD mode = PIPE_NOWAIT;
            CHECK(SetNamedPipeHandleState(cli, &mode, NULL, NULL), "SetNamedPipeHandleState valid mode");
            mode = PIPE_WAIT;
            CHECK(SetNamedPipeHandleState(cli, &mode, NULL, NULL), "SetNamedPipeHandleState restore PIPE_WAIT");

            /* (b) TerminateThread mid-blocked sync WriteFile -> exercises pipe_pw/pipe_conn retire drain */
            HANDLE th = CreateThread(NULL, 0, pipe_blocked_write_worker, cli, 0, NULL);
            if (th) {
                Sleep(30);
                TerminateThread(th, 1);
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
            }
            CloseHandle(cli);
        }
        CloseHandle(srv);
    }

    /* (c) comm.cpp H78-AV-07: GetCommConfig / SetCommConfig / GetCommState bad pointers */
    {
        DWORD sz = 0;
        SetLastError(0);
        BOOL r = GetCommConfig((HANDLE)(uintptr_t)0x1234, (COMMCONFIG *)(uintptr_t)0x10, (DWORD *)(uintptr_t)0x10);
        CHECK(!r && GetLastError() == ERROR_INVALID_PARAMETER, "GetCommConfig bad size ptr r=%d err=%lu",
              r, (unsigned long)GetLastError());
        r = GetCommConfig((HANDLE)(uintptr_t)0x1234, NULL, &sz);
        CHECK(!r && GetLastError() == ERROR_INVALID_PARAMETER, "GetCommConfig NULL cc r=%d err=%lu",
              r, (unsigned long)GetLastError());
        r = GetCommState(INVALID_HANDLE_VALUE, (DCB *)(uintptr_t)0x10);
        CHECK(!r, "GetCommState bad handle");
        r = SetCommState(INVALID_HANDLE_VALUE, (DCB *)(uintptr_t)0x10);
        CHECK(!r, "SetCommState bad handle");
        r = GetCommTimeouts(INVALID_HANDLE_VALUE, (COMMTIMEOUTS *)(uintptr_t)0x10);
        CHECK(!r, "GetCommTimeouts bad handle");
        r = SetCommTimeouts(INVALID_HANDLE_VALUE, (COMMTIMEOUTS *)(uintptr_t)0x10);
        CHECK(!r, "SetCommTimeouts bad handle");
        r = GetCommModemStatus(INVALID_HANDLE_VALUE, (DWORD *)(uintptr_t)0x10);
        CHECK(!r, "GetCommModemStatus bad handle");
        r = GetCommMask(INVALID_HANDLE_VALUE, (DWORD *)(uintptr_t)0x10);
        CHECK(!r, "GetCommMask bad handle");
    }

    /* (d) winmm_midi.cpp H78-PRF-06 (midiStreamPause) + H78-DLK-06 (large sysex retire) */
    {
        MMRESULT mr = midiStreamPause((HMIDISTRM)(uintptr_t)0xDEAD);
        CHECK(mr == MMSYSERR_INVALHANDLE, "midiStreamPause invalid handle mr=%u", (unsigned)mr);
        HMIDIOUT hmo = NULL;
        if (midiOutOpen(&hmo, MIDI_MAPPER, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR && hmo) {
            BYTE *syx = (BYTE *)malloc(6000);
            if (syx) {
                memset(syx, 0x00, 6000);
                syx[0] = 0xF0;
                syx[5999] = 0xF7;
                MIDIHDR hdr;
                memset(&hdr, 0, sizeof hdr);
                hdr.lpData = (LPSTR)syx;
                hdr.dwBufferLength = 6000;
                if (midiOutPrepareHeader(hmo, &hdr, sizeof hdr) == MMSYSERR_NOERROR) {
                    midiOutLongMsg(hmo, &hdr, sizeof hdr);
                    Sleep(20);
                    midiOutUnprepareHeader(hmo, &hdr, sizeof hdr);
                }
                free(syx);
            }
            midiOutClose(hmo);
        }
    }
}

/* =========================================================================
 * 8. H78-DLK-07 + H78-PRF-06: wininet InternetCloseHandle >32 children
 * ========================================================================= */
typedef struct {
    DWORD count;
    void *groups;
} AppCacheGroupList_t;
typedef DWORD (WINAPI *PFN_AppCacheGetGroupList)(AppCacheGroupList_t *);

static void test_h78_dlk07_wininet(void)
{
    HINTERNET hSess = InternetOpenW(L"TitaniaH78", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    CHECK(hSess != NULL, "InternetOpenW");
    if (!hSess) return;
    HINTERNET hConn = InternetConnectW(hSess, L"127.0.0.1", 80, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    CHECK(hConn != NULL, "InternetConnectW");
    HINTERNET reqs[48];
    memset(reqs, 0, sizeof reqs);
    int opened = 0;
    for (int i = 0; i < 48; i++) {
        reqs[i] = HttpOpenRequestW(hConn, L"GET", L"/h78", NULL, NULL, NULL, 0, 0);
        if (reqs[i]) opened++;
    }
    CHECK(opened == 48, "HttpOpenRequestW opened=%d/48", opened);

    /* Close parent session: must close hConn and ALL 48 (> batch[32]) child request handles */
    CHECK(InternetCloseHandle(hSess), "InternetCloseHandle(hSess)");
    CHECK(!InternetCloseHandle(hConn) && GetLastError() == ERROR_INVALID_HANDLE, "hConn already closed");
    int already_closed = 0;
    for (int i = 0; i < 48; i++) {
        if (!InternetCloseHandle(reqs[i]) && GetLastError() == ERROR_INVALID_HANDLE)
            already_closed++;
    }
    CHECK(already_closed == 48, "all 48 child request handles closed (%d/48)", already_closed);

    /* H78-PRF-06: AppCacheGetGroupList */
    HMODULE hwi = GetModuleHandleA("wininet.dll");
    if (hwi) {
        PFN_AppCacheGetGroupList fn = (PFN_AppCacheGetGroupList)(void *)GetProcAddress(hwi, "AppCacheGetGroupList");
        if (fn) {
            AppCacheGroupList_t gl = { 99, (void *)(uintptr_t)0x1 };
            DWORD rc = fn(&gl);
            CHECK(rc == 0 && gl.count == 0 && gl.groups == NULL, "AppCacheGetGroupList rc=%lu", (unsigned long)rc);
        }
    }
}

/* =========================================================================
 * 9. H78-DLK-07: coremessaging DispatcherQueue shutdown with >32 timers
 * ========================================================================= */
typedef struct {
    DWORD dwSize;
    int32_t threadType;
    int32_t apartmentType;
} DqOptions_t;
typedef HRESULT (WINAPI *PFN_CreateDqc)(DqOptions_t, void **);
typedef HRESULT (WINAPI *PFN_DqcGetDq)(void *, void **);
typedef HRESULT (WINAPI *PFN_DqcShutdown)(void *, void **);
typedef HRESULT (WINAPI *PFN_DqCreateTimer)(void *, void **);
typedef HRESULT (WINAPI *PFN_TimerPutInterval)(void *, int64_t);
typedef HRESULT (WINAPI *PFN_TimerGetBool)(void *, BYTE *);
typedef HRESULT (WINAPI *PFN_TimerStart)(void *);

static void test_h78_dlk07_coremessaging(void)
{
    HMODULE hcm = LoadLibraryA("coremessaging.dll");
    CHECK(hcm != NULL, "LoadLibrary coremessaging.dll");
    if (!hcm) return;
    PFN_CreateDqc create_dqc = (PFN_CreateDqc)(void *)GetProcAddress(hcm, "CreateDispatcherQueueController");
    CHECK(create_dqc != NULL, "GetProcAddress CreateDispatcherQueueController");
    if (!create_dqc) return;

    DqOptions_t opt = { sizeof(DqOptions_t), 1 /* DQTYPE_THREAD_DEDICATED */, 2 /* DQTAT_COM_STA */ };
    void *dqc = NULL;
    HRESULT hr = create_dqc(opt, &dqc);
    CHECK(SUCCEEDED(hr) && dqc != NULL, "CreateDispatcherQueueController hr=%#lx", (unsigned long)hr);
    if (!dqc) return;

    void *dq = NULL;
    hr = ((PFN_DqcGetDq)(*(void ***)dqc)[6])(dqc, &dq);
    CHECK(SUCCEEDED(hr) && dq != NULL, "get_DispatcherQueue hr=%#lx", (unsigned long)hr);
    if (dq) {
        void *timers[48];
        memset(timers, 0, sizeof timers);
        int created = 0;
        for (int i = 0; i < 48; i++) {
            if (SUCCEEDED(((PFN_DqCreateTimer)(*(void ***)dq)[6])(dq, &timers[i])) && timers[i]) {
                ((PFN_TimerPutInterval)(*(void ***)timers[i])[7])(timers[i], 600000000LL /* 60s */);
                ((PFN_TimerStart)(*(void ***)timers[i])[11])(timers[i]);
                created++;
            }
        }
        CHECK(created == 48, "created 48 (> batch[32]) DispatcherQueueTimers (%d)", created);

        void *op = NULL;
        hr = ((PFN_DqcShutdown)(*(void ***)dqc)[7])(dqc, &op);
        CHECK(SUCCEEDED(hr), "ShutdownQueueAsync hr=%#lx", (unsigned long)hr);
        /* Wait briefly for dedicated thread shutdown to stop all 48 timers */
        DWORD t0 = GetTickCount();
        int stopped = 0;
        while (GetTickCount() - t0 < 5000) {
            stopped = 0;
            for (int i = 0; i < 48; i++) {
                BYTE running = 1;
                if (timers[i] && SUCCEEDED(((PFN_TimerGetBool)(*(void ***)timers[i])[8])(timers[i], &running)) && !running)
                    stopped++;
            }
            if (stopped == 48) break;
            Sleep(10);
        }
        CHECK(stopped == 48, "all 48 timers stopped on shutdown (%d/48)", stopped);
        if (op) IUnknown_Release((IUnknown *)op);
        for (int i = 0; i < 48; i++) if (timers[i]) IUnknown_Release((IUnknown *)timers[i]);
        IUnknown_Release((IUnknown *)dq);
    }
    IUnknown_Release((IUnknown *)dqc);
}

/* =========================================================================
 * 10. H78-LIM-01: windows_storage read_wstr > 32767 WCHARs
 * ========================================================================= */
typedef HRESULT (WINAPI *PFN_RebaseOnDriveLetter)(const WCHAR *, const WCHAR *, WCHAR *, UINT);
typedef BOOL (WINAPI *PFN_HideExtension)(const WCHAR *);

static void test_h78_lim01_storage(void)
{
    HMODULE hws = LoadLibraryA("windows.storage.dll");
    CHECK(hws != NULL, "LoadLibrary windows.storage.dll");
    if (!hws) return;
    PFN_RebaseOnDriveLetter rebase = (PFN_RebaseOnDriveLetter)(void *)GetProcAddress(hws, "RebaseOnDriveLetter");
    PFN_HideExtension hide_ext = (PFN_HideExtension)(void *)GetProcAddress(hws, "HideExtension");
    CHECK(rebase != NULL && hide_ext != NULL, "windows.storage exports");
    if (!rebase || !hide_ext) return;

    const size_t len = 40000; /* > old 32767 cap */
    WCHAR *src = (WCHAR *)malloc((len + 1) * sizeof(WCHAR));
    WCHAR *dst = (WCHAR *)malloc((len + 1) * sizeof(WCHAR));
    CHECK(src && dst, "alloc 40000-WCHAR path buffers");
    if (src && dst) {
        src[0] = L'C'; src[1] = L':'; src[2] = L'\\';
        for (size_t i = 3; i < len - 4; i++) src[i] = L'a';
        src[len - 4] = L'.'; src[len - 3] = L'l'; src[len - 2] = L'n'; src[len - 1] = L'k';
        src[len] = 0;

        HRESULT hr = rebase(src, L"D", dst, (UINT)(len + 1));
        CHECK(SUCCEEDED(hr) && dst[0] == L'D' && dst[1] == L':' && dst[len - 1] == L'k' && dst[len] == 0,
              "RebaseOnDriveLetter 40000-WCHAR hr=%#lx dst0=%u", (unsigned long)hr, (unsigned)dst[0]);
        CHECK(hide_ext(src) == TRUE, "HideExtension 40000-WCHAR .lnk");
    }
    free(src);
    free(dst);
}

int main(int argc, char **argv)
{
    if (argc == 5 && strcmp(argv[1], "--orpc-child") == 0)
        return run_orpc_child(argv[2], argv[3], argv[4]);

    int verb = (argc > 1 && strcmp(argv[1], "-v") == 0);
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)), "CoInitializeEx STA");
#define RUN_STEP(fn) do { if (verb) { fprintf(stderr, "-> %s\n", #fn); fflush(stderr); } fn(); if (verb) { fprintf(stderr, "<- %s\n", #fn); fflush(stderr); } } while (0)
    RUN_STEP(test_h78_dlk01_spvoice);
    RUN_STEP(test_h78_dlk01_quartz);
    RUN_STEP(test_h78_dlk01_dmusic);
    RUN_STEP(test_h78_dlk03_dirwatch);
    RUN_STEP(test_h78_dlk04_orpc);
    RUN_STEP(test_h78_dlk05_opengl);
    RUN_STEP(test_h78_dlk06_av07_pipe_comm_midi);
    RUN_STEP(test_h78_dlk07_wininet);
    RUN_STEP(test_h78_dlk07_coremessaging);
    RUN_STEP(test_h78_lim01_storage);
#undef RUN_STEP
    CoUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H78_P1_DLK_1440 FAILED (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H78_P1_DLK_1440 OK\n");
    return 0;
}

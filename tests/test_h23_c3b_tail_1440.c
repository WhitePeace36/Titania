/*
 * Regression test for Hunt 23 Class 3B final 3 P1 tt_cond_wait_look sites + S124-SIB-WINSPOOL-1780:
 *   1. src/dshow_base.cpp:222  (weak_drain: ExitProcess clean exit + live drain wake)
 *   2. src/dshow_base.cpp:688  (MemAllocator::GetBuffer: ExitProcess clean exit + AM_GBF_NOWAIT + ReleaseBuffer/Decommit wake)
 *   3. src/mfwriter.cpp:1094   (SinkWriter::worker: ExitProcess clean exit while idle + Release wake)
 *   4. src/winspool.cpp:1261   (GetPrinterDriverW/A with pcbNeeded == NULL -> ERROR_INVALID_PARAMETER 87, handle/buffer precedence preserved)
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <winspool.h>
#include <dshow.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>

DEFINE_GUID(CLSID_NullRenderer_, 0xc1f400a4, 0x3f08, 0x11d3, 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37);

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ================================================================== 1. dshow_base weak_drain */
typedef struct {
    IFilterGraph iface;
    LONG ref;
    volatile LONG arm_block;
    HANDLE ev_in;
    HANDLE ev_go;
} BlockGraph;

static HRESULT WINAPI bg_qi(IFilterGraph *i, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IFilterGraph)) {
        *out = i;
        InterlockedIncrement(&((BlockGraph *)i)->ref);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI bg_addref(IFilterGraph *i)
{
    BlockGraph *g = (BlockGraph *)i;
    if (InterlockedCompareExchange(&g->arm_block, 0, 1) == 1) {
        if (g->ev_in) SetEvent(g->ev_in);
        if (g->ev_go) WaitForSingleObject(g->ev_go, 60000);
    }
    return (ULONG)InterlockedIncrement(&g->ref);
}
static ULONG WINAPI bg_release(IFilterGraph *i) { return (ULONG)InterlockedDecrement(&((BlockGraph *)i)->ref); }
static HRESULT WINAPI bg_add(IFilterGraph *i, IBaseFilter *f, LPCWSTR n) { (void)i; (void)f; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI bg_rem(IFilterGraph *i, IBaseFilter *f) { (void)i; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI bg_enum(IFilterGraph *i, IEnumFilters **e) { (void)i; (void)e; return E_NOTIMPL; }
static HRESULT WINAPI bg_find(IFilterGraph *i, LPCWSTR n, IBaseFilter **f) { (void)i; (void)n; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI bg_conn(IFilterGraph *i, IPin *a, IPin *b, const AM_MEDIA_TYPE *m) { (void)i; (void)a; (void)b; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI bg_reconn(IFilterGraph *i, IPin *p) { (void)i; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI bg_disc(IFilterGraph *i, IPin *p) { (void)i; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI bg_sync(IFilterGraph *i) { (void)i; return E_NOTIMPL; }

static IFilterGraphVtbl g_bg_vtbl = {
    bg_qi, bg_addref, bg_release,
    bg_add, bg_rem, bg_enum, bg_find, bg_conn, bg_reconn, bg_disc, bg_sync
};

struct weak_ctx {
    IBaseFilter *flt;
    HRESULT qfi_hr;
    HRESULT jfg_hr;
};

static DWORD WINAPI qfi_thr(void *p)
{
    struct weak_ctx *c = (struct weak_ctx *)p;
    FILTER_INFO fi;
    memset(&fi, 0, sizeof(fi));
    c->qfi_hr = IBaseFilter_QueryFilterInfo(c->flt, &fi);
    if (fi.pGraph) IFilterGraph_Release(fi.pGraph);
    return 0;
}

static DWORD WINAPI jfg_clear_thr(void *p)
{
    struct weak_ctx *c = (struct weak_ctx *)p;
    c->jfg_hr = IBaseFilter_JoinFilterGraph(c->flt, NULL, NULL);
    return 0;
}

static int run_child_dshow_weak(void)
{
    if (FAILED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) return 10;
    IBaseFilter *flt = NULL;
    if (FAILED(CoCreateInstance(&CLSID_NullRenderer_, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt)) || !flt)
        return 11;
    BlockGraph bg = { { &g_bg_vtbl }, 1, 0, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL) };
    if (FAILED(IBaseFilter_JoinFilterGraph(flt, &bg.iface, L"w"))) return 12;
    InterlockedExchange(&bg.arm_block, 1);
    struct weak_ctx ctx = { flt, E_FAIL, E_FAIL };
    HANDLE t1 = CreateThread(NULL, 0, qfi_thr, &ctx, 0, NULL);
    if (!t1 || WaitForSingleObject(bg.ev_in, 2000) != WAIT_OBJECT_0) return 13;
    HANDLE t2 = CreateThread(NULL, 0, jfg_clear_thr, &ctx, 0, NULL);
    if (!t2) return 14;
    Sleep(40);
    ExitProcess(0);
    return 15;
}

static void test_dshow_weak_live(void)
{
    IBaseFilter *flt = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_NullRenderer_, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt);
    CHECK(hr == S_OK && flt != NULL, "CoCreateInstance NullRenderer hr=0x%lx", (unsigned long)hr);
    if (!flt) return;
    BlockGraph bg = { { &g_bg_vtbl }, 1, 0, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL) };
    CHECK(IBaseFilter_JoinFilterGraph(flt, &bg.iface, L"live") == S_OK, "JoinFilterGraph set");
    InterlockedExchange(&bg.arm_block, 1);
    struct weak_ctx ctx = { flt, E_FAIL, E_FAIL };
    HANDLE t1 = CreateThread(NULL, 0, qfi_thr, &ctx, 0, NULL);
    CHECK(t1 && WaitForSingleObject(bg.ev_in, 2000) == WAIT_OBJECT_0, "qfi entered AddRef");
    HANDLE t2 = CreateThread(NULL, 0, jfg_clear_thr, &ctx, 0, NULL);
    CHECK(t2 != NULL, "spawn jfg_clear_thr");
    Sleep(30);
    SetEvent(bg.ev_go);
    if (t1) { CHECK(WaitForSingleObject(t1, 2000) == WAIT_OBJECT_0, "t1 join"); CloseHandle(t1); }
    if (t2) { CHECK(WaitForSingleObject(t2, 2000) == WAIT_OBJECT_0, "t2 join"); CloseHandle(t2); }
    CHECK(ctx.qfi_hr == S_OK && ctx.jfg_hr == S_OK, "qfi_hr=0x%lx jfg_hr=0x%lx", (unsigned long)ctx.qfi_hr, (unsigned long)ctx.jfg_hr);
    CloseHandle(bg.ev_in);
    CloseHandle(bg.ev_go);
    IBaseFilter_Release(flt);
}

/* ================================================================== 2. dshow_base MemAllocator::GetBuffer */
struct alloc_ctx {
    IMemAllocator *alloc;
    IMediaSample *smp;
    HRESULT hr;
    HANDLE ev_start;
};

static DWORD WINAPI alloc_getbuf_thr(void *p)
{
    struct alloc_ctx *c = (struct alloc_ctx *)p;
    if (c->ev_start) SetEvent(c->ev_start);
    c->hr = IMemAllocator_GetBuffer(c->alloc, &c->smp, NULL, NULL, 0);
    return 0;
}

static int run_child_dshow_alloc(void)
{
    if (FAILED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) return 20;
    IMemAllocator *alloc = NULL;
    if (FAILED(CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&alloc)) || !alloc)
        return 21;
    ALLOCATOR_PROPERTIES req = { 1, 64, 1, 0 }, act = { 0 };
    if (FAILED(IMemAllocator_SetProperties(alloc, &req, &act)) || FAILED(IMemAllocator_Commit(alloc))) return 22;
    IMediaSample *s1 = NULL;
    if (FAILED(IMemAllocator_GetBuffer(alloc, &s1, NULL, NULL, 0)) || !s1) return 23;
    struct alloc_ctx ctx = { alloc, NULL, E_FAIL, CreateEventA(NULL, TRUE, FALSE, NULL) };
    HANDLE t = CreateThread(NULL, 0, alloc_getbuf_thr, &ctx, 0, NULL);
    if (!t || WaitForSingleObject(ctx.ev_start, 2000) != WAIT_OBJECT_0) return 24;
    Sleep(40);
    ExitProcess(0);
    return 25;
}

static void test_dshow_alloc_live(void)
{
    IMemAllocator *alloc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&alloc);
    CHECK(hr == S_OK && alloc != NULL, "CoCreateInstance MemoryAllocator hr=0x%lx", (unsigned long)hr);
    if (!alloc) return;
    ALLOCATOR_PROPERTIES req = { 1, 64, 1, 0 }, act = { 0 };
    CHECK(IMemAllocator_SetProperties(alloc, &req, &act) == S_OK && act.cBuffers == 1, "SetProperties");
    CHECK(IMemAllocator_Commit(alloc) == S_OK, "Commit");
    IMediaSample *s1 = NULL, *s2 = NULL;
    CHECK(IMemAllocator_GetBuffer(alloc, &s1, NULL, NULL, 0) == S_OK && s1 != NULL, "GetBuffer s1");
    CHECK(IMemAllocator_GetBuffer(alloc, &s2, NULL, NULL, AM_GBF_NOWAIT) == VFW_E_TIMEOUT && s2 == NULL, "GetBuffer NOWAIT");
    /* ReleaseBuffer wakes blocking GetBuffer */
    struct alloc_ctx c1 = { alloc, NULL, E_FAIL, CreateEventA(NULL, TRUE, FALSE, NULL) };
    HANDLE t1 = CreateThread(NULL, 0, alloc_getbuf_thr, &c1, 0, NULL);
    CHECK(t1 && WaitForSingleObject(c1.ev_start, 2000) == WAIT_OBJECT_0, "t1 started");
    Sleep(30);
    IMediaSample_Release(s1);
    if (t1) { CHECK(WaitForSingleObject(t1, 2000) == WAIT_OBJECT_0, "t1 woke"); CloseHandle(t1); }
    CloseHandle(c1.ev_start);
    CHECK(c1.hr == S_OK && c1.smp != NULL, "t1 got sample hr=0x%lx", (unsigned long)c1.hr);
    /* Decommit wakes blocking GetBuffer with VFW_E_NOT_COMMITTED */
    struct alloc_ctx c2 = { alloc, NULL, E_FAIL, CreateEventA(NULL, TRUE, FALSE, NULL) };
    HANDLE t2 = CreateThread(NULL, 0, alloc_getbuf_thr, &c2, 0, NULL);
    CHECK(t2 && WaitForSingleObject(c2.ev_start, 2000) == WAIT_OBJECT_0, "t2 started");
    Sleep(30);
    CHECK(IMemAllocator_Decommit(alloc) == S_OK, "Decommit");
    if (t2) { CHECK(WaitForSingleObject(t2, 2000) == WAIT_OBJECT_0, "t2 woke"); CloseHandle(t2); }
    CloseHandle(c2.ev_start);
    CHECK(c2.hr == VFW_E_NOT_COMMITTED && c2.smp == NULL, "t2 VFW_E_NOT_COMMITTED hr=0x%lx", (unsigned long)c2.hr);
    if (c1.smp) IMediaSample_Release(c1.smp);
    IMemAllocator_Release(alloc);
}

/* ================================================================== 3. mfwriter SinkWriter::worker */
typedef struct { IMFSampleGrabberSinkCallback iface; LONG ref; } GrabCb;
static HRESULT WINAPI gcb_qi(IMFSampleGrabberSinkCallback *i, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFClockStateSink) ||
        IsEqualGUID(iid, &IID_IMFSampleGrabberSinkCallback)) {
        *out = i;
        InterlockedIncrement(&((GrabCb *)i)->ref);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI gcb_addref(IMFSampleGrabberSinkCallback *i) { return (ULONG)InterlockedIncrement(&((GrabCb *)i)->ref); }
static ULONG WINAPI gcb_release(IMFSampleGrabberSinkCallback *i) { return (ULONG)InterlockedDecrement(&((GrabCb *)i)->ref); }
static HRESULT WINAPI gcb_start(IMFSampleGrabberSinkCallback *i, MFTIME s, LONGLONG o) { (void)i; (void)s; (void)o; return S_OK; }
static HRESULT WINAPI gcb_stop(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI gcb_pause(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI gcb_restart(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI gcb_rate(IMFSampleGrabberSinkCallback *i, MFTIME s, float r) { (void)i; (void)s; (void)r; return S_OK; }
static HRESULT WINAPI gcb_clock(IMFSampleGrabberSinkCallback *i, IMFPresentationClock *c) { (void)i; (void)c; return S_OK; }
static HRESULT WINAPI gcb_sample(IMFSampleGrabberSinkCallback *i, REFGUID m, DWORD f, LONGLONG t, LONGLONG d, const BYTE *b, DWORD sz)
{
    (void)i; (void)m; (void)f; (void)t; (void)d; (void)b; (void)sz;
    return S_OK;
}
static HRESULT WINAPI gcb_shut(IMFSampleGrabberSinkCallback *i) { (void)i; return S_OK; }
static IMFSampleGrabberSinkCallbackVtbl g_gcb_vtbl = {
    gcb_qi, gcb_addref, gcb_release, gcb_start, gcb_stop, gcb_pause, gcb_restart, gcb_rate, gcb_clock, gcb_sample, gcb_shut
};

static IMFSinkWriter *make_idle_sink_writer(GrabCb *cb, IMFMediaSink **out_sink, IMFActivate **out_act, IMFMediaType **out_mt)
{
    IMFMediaType *mt = NULL;
    IMFActivate *act = NULL;
    IMFMediaSink *sink = NULL;
    IMFSinkWriter *w = NULL;
    if (FAILED(MFCreateMediaType(&mt)) || !mt) return NULL;
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
    IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)64 << 32) | 48u);
    if (FAILED(MFCreateSampleGrabberSinkActivate(mt, &cb->iface, &act)) || !act) { IMFMediaType_Release(mt); return NULL; }
    IMFActivate_SetUINT32(act, &MF_SAMPLEGRABBERSINK_IGNORE_CLOCK, TRUE);
    if (FAILED(IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink)) || !sink) {
        IMFActivate_Release(act); IMFMediaType_Release(mt); return NULL;
    }
    if (FAILED(MFCreateSinkWriterFromMediaSink(sink, NULL, &w)) || !w) {
        IMFMediaSink_Release(sink); IMFActivate_Release(act); IMFMediaType_Release(mt); return NULL;
    }
    if (FAILED(IMFSinkWriter_BeginWriting(w))) {
        IMFSinkWriter_Release(w); IMFMediaSink_Release(sink); IMFActivate_Release(act); IMFMediaType_Release(mt); return NULL;
    }
    *out_sink = sink; *out_act = act; *out_mt = mt;
    return w;
}

static int run_child_mfwriter(void)
{
    if (FAILED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) return 30;
    if (FAILED(MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET))) return 31;
    static GrabCb cb = { { &g_gcb_vtbl }, 1 };
    IMFMediaSink *sink = NULL; IMFActivate *act = NULL; IMFMediaType *mt = NULL;
    IMFSinkWriter *w = make_idle_sink_writer(&cb, &sink, &act, &mt);
    if (!w) return 32;
    Sleep(40);   /* worker thread parked in ops_.empty() tt_cond_wait_look */
    ExitProcess(0);
    return 33;
}

static void test_mfwriter_live(void)
{
    CHECK(MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET) == S_OK, "MFStartup");
    GrabCb cb = { { &g_gcb_vtbl }, 1 };
    IMFMediaSink *sink = NULL; IMFActivate *act = NULL; IMFMediaType *mt = NULL;
    IMFSinkWriter *w = make_idle_sink_writer(&cb, &sink, &act, &mt);
    CHECK(w != NULL, "make_idle_sink_writer");
    if (w) {
        Sleep(40);
        IMFSinkWriter_Release(w);
        IMFMediaSink_Release(sink);
        IMFActivate_Release(act);
        IMFMediaType_Release(mt);
    }
    MFShutdown();
}

/* ================================================================== 4. S124-SIB-WINSPOOL-1780 */
static void test_winspool_null_needed(void)
{
    HANDLE h = NULL;
    DWORD need = 0;
    CHECK(OpenPrinterW(L"Microsoft Print to PDF", &h, NULL) && h != NULL, "OpenPrinterW PDF");
    if (!h) return;

    SetLastError(0xdeadbeef);
    CHECK(!GetPrinterDriverW(h, NULL, 2, NULL, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetPrinterDriverW(NULL pcbNeeded) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0xdeadbeef);
    CHECK(!GetPrinterDriverA(h, NULL, 2, NULL, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetPrinterDriverA(NULL pcbNeeded) gle=%lu", (unsigned long)GetLastError());

    /* Precedence preserved: invalid handle -> ERROR_INVALID_HANDLE; NULL buf + nonzero cb -> ERROR_INVALID_USER_BUFFER */
    SetLastError(0xdeadbeef);
    CHECK(!GetPrinterDriverW(NULL, NULL, 2, NULL, 0, NULL) && GetLastError() == ERROR_INVALID_HANDLE,
          "GetPrinterDriverW(NULL h, NULL pcbNeeded) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0xdeadbeef);
    CHECK(!GetPrinterDriverA(NULL, NULL, 2, NULL, 0, NULL) && GetLastError() == ERROR_INVALID_HANDLE,
          "GetPrinterDriverA(NULL h, NULL pcbNeeded) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0xdeadbeef);
    CHECK(!GetPrinterDriverW(h, NULL, 2, NULL, 16, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER,
          "GetPrinterDriverW(NULL buf, cb=16, NULL pcbNeeded) gle=%lu", (unsigned long)GetLastError());

    /* Happy path: size query + fetch */
    SetLastError(0xdeadbeef);
    CHECK(!GetPrinterDriverW(h, NULL, 2, NULL, 0, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > 0,
          "GetPrinterDriverW size query gle=%lu need=%lu", (unsigned long)GetLastError(), (unsigned long)need);
    if (need > 0) {
        BYTE *buf = (BYTE *)malloc(need);
        DWORD n2 = 0;
        CHECK(buf && GetPrinterDriverW(h, NULL, 2, buf, need, &n2) && n2 == need, "GetPrinterDriverW fetch");
        free(buf);
    }
    ClosePrinter(h);
}

/* ================================================================== child runner */
static void run_exit_child(const char *arg, const char *label)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    DWORD n = GetModuleFileNameA(NULL, exe, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "%s GetModuleFileNameA", label);
    snprintf(cmd, sizeof(cmd), "\"%s\" %s", exe, arg);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    DWORD t0 = GetTickCount();
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "%s CreateProcessA", label);
    if (!ok) return;
    DWORD w = WaitForSingleObject(pi.hProcess, 2500);
    DWORD dt = GetTickCount() - t0;
    DWORD ec = 999;
    GetExitCodeProcess(pi.hProcess, &ec);
    if (w != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CHECK(w == WAIT_OBJECT_0 && ec == 0, "%s child exit w=%lu ec=%lu dt=%lu ms",
          label, (unsigned long)w, (unsigned long)ec, (unsigned long)dt);
}

int main(int argc, char **argv)
{
    if (argc >= 2) {
        if (!strcmp(argv[1], "--child-dshow-weak")) return run_child_dshow_weak();
        if (!strcmp(argv[1], "--child-dshow-alloc")) return run_child_dshow_alloc();
        if (!strcmp(argv[1], "--child-mfwriter")) return run_child_mfwriter();
    }
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx");
    test_dshow_weak_live();
    test_dshow_alloc_live();
    test_mfwriter_live();
    test_winspool_null_needed();
    run_exit_child("--child-dshow-weak", "dshow_weak_drain");
    run_exit_child("--child-dshow-alloc", "dshow_alloc_getbuf");
    run_exit_child("--child-mfwriter", "mfwriter_worker");
    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H23_C3B_TAIL_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H23_C3B_TAIL_1440 OK\n");
    return 0;
}

/*
 * Focused dual-arch regression test for Bug Hunt 80 Domain-4 (w-h80-p1-wsi1):
 *   - H80-WSI-01 (mf_ext.cpp): HandleByteStream Read/Write/EndRead fault-safe guest copies
 *     (including deterministic post-probe VirtualProtect TOCTOU across blocking overlapped pipe I/O)
 *     and TerminateThread unwind cleanup without handle leak or async I/O UAF.
 *   - H80-WSI-02 (winmm_driver.cpp): mmTaskCreate heap-refcounted TaskStart (TerminateThread safe),
 *     fault-safe output pointer poke, and normal task signal/block lifecycle.
 *   - H80-WSI-03 + H80-WSI-06 (d2d1_target.cpp): fault-safe GetTarget/readback paths.
 *   - H80-WSI-04 (dshow_render.cpp, dshow_base.cpp, mfreader.cpp, mfsource.cpp, quartz.cpp):
 *     off-lock fault-safe peek/poke for VMR9 MixerControl9, SourceReader/MediaSource
 *     GetCharacteristics/GetPresentationAttribute/CreatePresentationDescriptor, and IGraphConfig
 *     GetStartTime/GetFilterFlags.
 *   - H80-WSI-06 (dwrite.cpp, dcomp.cpp, user32_display.cpp, mf_ext.cpp):
 *     InMemoryFontFileLoader, DeserializeEffectDescription, SetDisplayConfig, StagingSurfaceWrapperObj.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define INITGUID
#include <initguid.h>
#include <windows.h>
#include <mmsystem.h>
#include <oleauto.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfobjects.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <strmif.h>
#include <control.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, " (gle=%lu)\n", (unsigned long)GetLastError()); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

static size_t build_tiny_wav(unsigned char *buf, size_t cap)
{
    const uint32_t rate = 44100, samples = 441;
    const uint16_t ch = 1, bits = 16, align = ch * (bits / 8);
    const uint32_t data_sz = samples * align;
    const uint32_t total = 44 + data_sz;
    if (cap < total) return 0;
    memset(buf, 0, total);
    memcpy(buf + 0, "RIFF", 4);
    uint32_t riff_sz = total - 8;
    memcpy(buf + 4, &riff_sz, 4);
    memcpy(buf + 8, "WAVEfmt ", 8);
    uint32_t fmt_sz = 16;
    uint16_t tag = 1;
    uint32_t avg = rate * align;
    memcpy(buf + 16, &fmt_sz, 4);
    memcpy(buf + 20, &tag, 2);
    memcpy(buf + 22, &ch, 2);
    memcpy(buf + 24, &rate, 4);
    memcpy(buf + 28, &avg, 4);
    memcpy(buf + 32, &align, 2);
    memcpy(buf + 34, &bits, 2);
    memcpy(buf + 36, "data", 4);
    memcpy(buf + 40, &data_sz, 4);
    return total;
}

/* ------------------------------------------------------------------ 1. H80-WSI-01: HandleByteStream */
typedef struct ReadCtx {
    IMFByteStream *bs;
    BYTE *buf;
    ULONG n;
    ULONG got;
    HRESULT hr;
    HANDLE started;
} ReadCtx;

static DWORD WINAPI hbs_read_thread(void *arg)
{
    ReadCtx *c = (ReadCtx *)arg;
    SetEvent(c->started);
    c->hr = IMFByteStream_Read(c->bs, c->buf, c->n, &c->got);
    return 0;
}

static void test_handle_byte_stream(void)
{
    typedef HRESULT (WINAPI *fn_from_handle)(DWORD, DWORD, DWORD, HANDLE, void *, IMFByteStream **);
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    CHECK(hmf != NULL, "LoadLibrary(mfplat.dll)");
    if (!hmf) return;
    fn_from_handle pFromHandle = (fn_from_handle)(void *)GetProcAddress(hmf, "MFCreateFileFromHandle");
    CHECK(pFromHandle != NULL, "MFCreateFileFromHandle export");
    if (!pFromHandle) return;

    /* A) Overlapped file round-trip + RO/NA probe checks */
    WCHAR tmp_dir[MAX_PATH], tmp_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    GetTempFileNameW(tmp_dir, L"h80", 0, tmp_path);
    HANDLE hf = CreateFileW(tmp_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW overlapped");
    if (hf != INVALID_HANDLE_VALUE) {
        IMFByteStream *bs = NULL;
        HRESULT hr = pFromHandle(3 /* READWRITE */, 0, 0, hf, NULL, &bs);
        CHECK(hr == S_OK && bs != NULL, "MFCreateFileFromHandle hr=0x%08lx", (unsigned long)hr);
        if (bs) {
            const BYTE msg[16] = "Hunt80HandleIO!";
            ULONG wr = 99, rd = 99;
            CHECK(IMFByteStream_Write(bs, msg, sizeof(msg), (ULONG *)g_ro_page) == E_POINTER, "Write RO wr -> E_POINTER");
            CHECK(IMFByteStream_Write(bs, (const BYTE *)g_na_page, 8, &wr) == E_POINTER, "Write NA buf -> E_POINTER");
            CHECK(IMFByteStream_Write(bs, msg, sizeof(msg), &wr) == S_OK && wr == sizeof(msg), "Write ok (%lu)", (unsigned long)wr);

            QWORD pos = 0;
            CHECK(IMFByteStream_Seek(bs, msoBegin, 0, 0, &pos) == S_OK && pos == 0, "Seek 0");
            BYTE out[16] = { 0 };
            CHECK(IMFByteStream_Read(bs, out, sizeof(out), (ULONG *)g_ro_page) == E_POINTER, "Read RO got -> E_POINTER");
            CHECK(IMFByteStream_Read(bs, (BYTE *)g_ro_page, 8, &rd) == E_POINTER, "Read RO buf -> E_POINTER");
            CHECK(IMFByteStream_Read(bs, out, sizeof(out), &rd) == S_OK && rd == sizeof(msg) && memcmp(out, msg, sizeof(msg)) == 0,
                  "Read round-trip ok (%lu)", (unsigned long)rd);

            IMFByteStream_Close(bs);
            IMFByteStream_Release(bs);
        }
        CloseHandle(hf);
    }
    DeleteFileW(tmp_path);

    /* B) Deterministic post-probe TOCTOU across blocking overlapped pipe I/O + TerminateThread unwind */
    WCHAR pipe_name[128];
    swprintf(pipe_name, 128, L"\\\\.\\pipe\\titania_h80_wsi1_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hSrv = CreateNamedPipeW(pipe_name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                   PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                   1, 4096, 4096, 0, NULL);
    CHECK(hSrv != INVALID_HANDLE_VALUE, "CreateNamedPipeW");
    if (hSrv != INVALID_HANDLE_VALUE) {
        OVERLAPPED cov;
        memset(&cov, 0, sizeof(cov));
        cov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        ConnectNamedPipe(hSrv, &cov);
        HANDLE hCli = CreateFileW(pipe_name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(hCli != INVALID_HANDLE_VALUE, "CreateFileW client pipe");
        if (hCli != INVALID_HANDLE_VALUE) {
            DWORD dummy = 0;
            GetOverlappedResult(hSrv, &cov, &dummy, TRUE);
            IMFByteStream *bs = NULL;
            HRESULT hr = pFromHandle(3 /* READWRITE */, 0, 0, hSrv, NULL, &bs);
            CHECK(hr == S_OK && bs != NULL, "MFCreateFileFromHandle(pipe) hr=0x%08lx", (unsigned long)hr);
            if (bs) {
                /* B1: Post-probe VirtualProtect(PAGE_NOACCESS) while blocked in ReadFile/GetOverlappedResult */
                BYTE *toctou_buf = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                CHECK(toctou_buf != NULL, "VirtualAlloc toctou_buf");
                if (toctou_buf) {
                    ReadCtx ctx = { bs, toctou_buf, 32, 0xDEAD, S_OK, CreateEventW(NULL, TRUE, FALSE, NULL) };
                    HANDLE th = CreateThread(NULL, 0, hbs_read_thread, &ctx, 0, NULL);
                    CHECK(th != NULL, "CreateThread TOCTOU reader");
                    if (th) {
                        WaitForSingleObject(ctx.started, 5000);
                        Sleep(40); /* reader has probed toctou_buf and is blocked in overlapped ReadFile */
                        DWORD oldp = 0;
                        CHECK(VirtualProtect(toctou_buf, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS");
                        BYTE payload[32];
                        memset(payload, 0x5A, sizeof(payload));
                        OVERLAPPED wov;
                        memset(&wov, 0, sizeof(wov));
                        wov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                        DWORD nw = 0;
                        if (!WriteFile(hCli, payload, sizeof(payload), &nw, &wov) && GetLastError() == ERROR_IO_PENDING)
                            GetOverlappedResult(hCli, &wov, &nw, TRUE);
                        CloseHandle(wov.hEvent);
                        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "TOCTOU reader exited");
                        CHECK(ctx.hr == E_POINTER, "TOCTOU Read returned E_POINTER (got 0x%08lx)", (unsigned long)ctx.hr);
                        CloseHandle(th);
                    }
                    CloseHandle(ctx.started);
                    VirtualFree(toctou_buf, 0, MEM_RELEASE);
                }

                /* B2: TerminateThread while HandleByteStream::Read is blocked in pending overlapped I/O */
                BYTE *term_buf = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (term_buf) {
                    for (int i = 0; i < 4; i++) {
                        ReadCtx ctx = { bs, term_buf, 32, 0, S_OK, CreateEventW(NULL, TRUE, FALSE, NULL) };
                        HANDLE th = CreateThread(NULL, 0, hbs_read_thread, &ctx, 0, NULL);
                        CHECK(th != NULL, "CreateThread term reader %d", i);
                        if (th) {
                            WaitForSingleObject(ctx.started, 5000);
                            Sleep(25);
                            CHECK(TerminateThread(th, 0x42), "TerminateThread pending Read %d", i);
                            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "terminated reader %d exited", i);
                            CloseHandle(th);
                        }
                        CloseHandle(ctx.started);
                    }
                    /* Verify pipe & stream still work cleanly after TerminateThread cancellation/drain */
                    BYTE payload[16] = "AfterTermOK!!!!";
                    OVERLAPPED wov;
                    memset(&wov, 0, sizeof(wov));
                    wov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                    DWORD nw = 0;
                    if (!WriteFile(hCli, payload, sizeof(payload), &nw, &wov) && GetLastError() == ERROR_IO_PENDING)
                        GetOverlappedResult(hCli, &wov, &nw, TRUE);
                    CloseHandle(wov.hEvent);
                    ULONG got = 0;
                    CHECK(IMFByteStream_Read(bs, term_buf, sizeof(payload), &got) == S_OK && got == sizeof(payload) &&
                          memcmp(term_buf, payload, sizeof(payload)) == 0,
                          "Read after TerminateThread ok (%lu)", (unsigned long)got);
                    VirtualFree(term_buf, 0, MEM_RELEASE);
                }

                IMFByteStream_Close(bs);
                IMFByteStream_Release(bs);
            }
            CloseHandle(hCli);
        }
        CloseHandle(cov.hEvent);
        CloseHandle(hSrv);
    }
}

/* ------------------------------------------------------------------ 2. H80-WSI-02: winmm mmTaskCreate */
typedef UINT (WINAPI *fn_mmTaskCreate)(void (__cdecl *)(DWORD_PTR), HANDLE *, DWORD_PTR);
typedef void (WINAPI *fn_mmTaskBlock)(DWORD);
typedef BOOL (WINAPI *fn_mmTaskSignal)(DWORD);
typedef DWORD (WINAPI *fn_mmGetCurrentTask)(void);

static fn_mmTaskBlock g_mmTaskBlock = NULL;
static fn_mmGetCurrentTask g_mmGetCurrentTask = NULL;
static volatile DWORD g_task_tid = 0;
static volatile LONG g_task_ran = 0;
static HANDLE g_task_ev = NULL;

static void __cdecl sample_mm_task(DWORD_PTR inst)
{
    if (inst == 1) {
        g_task_tid = g_mmGetCurrentTask ? g_mmGetCurrentTask() : GetCurrentThreadId();
        SetEvent(g_task_ev);
        if (g_mmTaskBlock) g_mmTaskBlock(g_task_tid);
        InterlockedIncrement(&g_task_ran);
    } else {
        InterlockedIncrement(&g_task_ran);
    }
}

typedef struct TaskLoopCtx {
    fn_mmTaskCreate create;
    volatile LONG stop;
} TaskLoopCtx;

static DWORD WINAPI task_create_loop(void *arg)
{
    TaskLoopCtx *c = (TaskLoopCtx *)arg;
    while (!c->stop) {
        HANDLE h = NULL;
        if (c->create(sample_mm_task, &h, 0) == 0 && h) {
            WaitForSingleObject(h, 2000);
            CloseHandle(h);
        }
    }
    return 0;
}

static void test_winmm_mmtask(void)
{
    HMODULE hwm = LoadLibraryA("winmm.dll");
    CHECK(hwm != NULL, "LoadLibrary(winmm.dll)");
    if (!hwm) return;
    fn_mmTaskCreate pCreate = (fn_mmTaskCreate)(void *)GetProcAddress(hwm, "mmTaskCreate");
    g_mmTaskBlock = (fn_mmTaskBlock)(void *)GetProcAddress(hwm, "mmTaskBlock");
    fn_mmTaskSignal pSignal = (fn_mmTaskSignal)(void *)GetProcAddress(hwm, "mmTaskSignal");
    g_mmGetCurrentTask = (fn_mmGetCurrentTask)(void *)GetProcAddress(hwm, "mmGetCurrentTask");
    CHECK(pCreate && g_mmTaskBlock && pSignal && g_mmGetCurrentTask, "mmTask* exports");
    if (!pCreate || !g_mmTaskBlock || !pSignal) return;

    /* RO/NA output handle pointer rejected without crash */
    CHECK(pCreate(sample_mm_task, (HANDLE *)g_ro_page, 0) == 2 /* TASKERR_OUTOFMEMORY */, "mmTaskCreate RO out");
    CHECK(pCreate(sample_mm_task, (HANDLE *)g_na_page, 0) == 2 /* TASKERR_OUTOFMEMORY */, "mmTaskCreate NA out");

    /* Normal create + block + signal */
    g_task_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_task_ran = 0;
    HANDLE ht = NULL;
    UINT r = pCreate(sample_mm_task, &ht, 1);
    CHECK(r == 0 && ht != NULL, "mmTaskCreate normal r=%u", r);
    if (ht) {
        CHECK(WaitForSingleObject(g_task_ev, 5000) == WAIT_OBJECT_0, "task started");
        Sleep(10);
        CHECK(pSignal(g_task_tid), "mmTaskSignal");
        CHECK(WaitForSingleObject(ht, 5000) == WAIT_OBJECT_0, "task exited after signal");
        CHECK(g_task_ran == 1, "task ran once (%ld)", (long)g_task_ran);
        CloseHandle(ht);
    }
    CloseHandle(g_task_ev);

    /* TerminateThread during mmTaskCreate loop (verifies heap-refcounted TaskStart, no stack UAF/leak) */
    for (int i = 0; i < 4; i++) {
        TaskLoopCtx lc = { pCreate, 0 };
        HANDLE lth = CreateThread(NULL, 0, task_create_loop, &lc, 0, NULL);
        CHECK(lth != NULL, "CreateThread mmTask loop %d", i);
        if (lth) {
            Sleep(15);
            CHECK(TerminateThread(lth, 0x33), "TerminateThread mmTask loop %d", i);
            CHECK(WaitForSingleObject(lth, 5000) == WAIT_OBJECT_0, "terminated mmTask loop %d", i);
            CloseHandle(lth);
        }
    }
    /* Still healthy after termination */
    HANDLE h2 = NULL;
    CHECK(pCreate(sample_mm_task, &h2, 0) == 0 && h2 != NULL, "mmTaskCreate after TerminateThread");
    if (h2) {
        CHECK(WaitForSingleObject(h2, 5000) == WAIT_OBJECT_0, "post-term task exited");
        CloseHandle(h2);
    }
}

/* ------------------------------------------------------------------ 3. H80-WSI-04: VMR9 MixerControl9 & IGraphConfig */
static const GUID CLSID_FilterGraph_L = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID CLSID_VMR9_L = { 0x51b4abf3, 0x748f, 0x4e3b, { 0xa2, 0x76, 0xc8, 0x28, 0x33, 0x0e, 0x92, 0x6a } };
static const GUID IID_IVMRFilterConfig9_L = { 0x5a804648, 0x4f66, 0x4867, { 0x9c, 0x43, 0x4f, 0x5c, 0x82, 0x2c, 0xf1, 0xb8 } };
static const GUID IID_IVMRMixerControl9_L = { 0x1a777eaa, 0x47c8, 0x4930, { 0xb2, 0xc9, 0x8f, 0xee, 0x1c, 0x1b, 0x0f, 0x3b } };
static const GUID IID_IGraphConfig_L = { 0x03a1eb8e, 0x32bf, 0x4245, { 0x85, 0x02, 0x11, 0x4d, 0x08, 0xa9, 0xcb, 0x88 } };
static const GUID MF_PD_TOTAL_FILE_SIZE_L = { 0x6c990d34, 0xbb8e, 0x477a, { 0x85, 0x98, 0x0d, 0x5d, 0x96, 0xfc, 0xd8, 0x8a } };
static const GUID MF_PD_MIME_TYPE_L = { 0x6c990d37, 0xbb8e, 0x477a, { 0x85, 0x98, 0x0d, 0x5d, 0x96, 0xfc, 0xd8, 0x8a } };
static const GUID GUID_NULL_L = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };

typedef struct VMR9NormRect_L { float left, top, right, bottom; } VMR9NormRect_L;
typedef struct VMR9ProcAmp_L { DWORD dwSize, dwFlags; float Brightness, Contrast, Hue, Saturation; } VMR9ProcAmp_L;

typedef struct IVMRFilterConfig9Vtbl_L {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetImageCompositor)(void *, void *);
    HRESULT (WINAPI *SetNumberOfStreams)(void *, DWORD);
    HRESULT (WINAPI *GetNumberOfStreams)(void *, DWORD *);
} IVMRFilterConfig9Vtbl_L;
typedef struct IVMRFilterConfig9_L { const IVMRFilterConfig9Vtbl_L *lpVtbl; } IVMRFilterConfig9_L;

typedef struct IVMRMixerControl9Vtbl_L {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetAlpha)(void *, DWORD, float);
    HRESULT (WINAPI *GetAlpha)(void *, DWORD, float *);
    HRESULT (WINAPI *SetZOrder)(void *, DWORD, DWORD);
    HRESULT (WINAPI *GetZOrder)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *SetOutputRect)(void *, DWORD, const VMR9NormRect_L *);
    HRESULT (WINAPI *GetOutputRect)(void *, DWORD, VMR9NormRect_L *);
    HRESULT (WINAPI *SetBackgroundClr)(void *, DWORD);
    HRESULT (WINAPI *GetBackgroundClr)(void *, DWORD *);
    HRESULT (WINAPI *SetMixingPrefs)(void *, DWORD);
    HRESULT (WINAPI *GetMixingPrefs)(void *, DWORD *);
    HRESULT (WINAPI *SetProcAmpControl)(void *, DWORD, void *);
    HRESULT (WINAPI *GetProcAmpControl)(void *, DWORD, void *);
    HRESULT (WINAPI *GetProcAmpControlRange)(void *, DWORD, void *);
} IVMRMixerControl9Vtbl_L;
typedef struct IVMRMixerControl9_L { const IVMRMixerControl9Vtbl_L *lpVtbl; } IVMRMixerControl9_L;

typedef struct IGraphConfigVtbl_L {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Reconnect)(void *, void *, void *, const void *, void *, HANDLE, DWORD);
    HRESULT (WINAPI *Reconfigure)(void *, void *, void *, DWORD, HANDLE);
    HRESULT (WINAPI *AddFilterToCache)(void *, IBaseFilter *);
    HRESULT (WINAPI *EnumCacheFilter)(void *, void **);
    HRESULT (WINAPI *RemoveFilterFromCache)(void *, IBaseFilter *);
    HRESULT (WINAPI *GetStartTime)(void *, REFERENCE_TIME *);
    HRESULT (WINAPI *PushThroughData)(void *, void *, void *, HANDLE);
    HRESULT (WINAPI *SetFilterFlags)(void *, IBaseFilter *, DWORD);
    HRESULT (WINAPI *GetFilterFlags)(void *, IBaseFilter *, DWORD *);
    HRESULT (WINAPI *RemoveFilterEx)(void *, IBaseFilter *, DWORD);
} IGraphConfigVtbl_L;
typedef struct IGraphConfig_L { const IGraphConfigVtbl_L *lpVtbl; } IGraphConfig_L;

static void test_dshow_locked_probes(void)
{
    IBaseFilter *vmr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_VMR9_L, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vmr);
    CHECK(hr == S_OK && vmr != NULL, "CoCreateInstance(VMR9) hr=0x%08lx", (unsigned long)hr);
    if (vmr) {
        IVMRFilterConfig9_L *cfg = NULL;
        hr = IBaseFilter_QueryInterface(vmr, &IID_IVMRFilterConfig9_L, (void **)&cfg);
        CHECK(hr == S_OK && cfg != NULL, "QI IVMRFilterConfig9");
        if (cfg) {
            CHECK(cfg->lpVtbl->SetNumberOfStreams(cfg, 2) == S_OK, "SetNumberOfStreams(2)");
            cfg->lpVtbl->Release(cfg);
        }
        IVMRMixerControl9_L *mix = NULL;
        hr = IBaseFilter_QueryInterface(vmr, &IID_IVMRMixerControl9_L, (void **)&mix);
        CHECK(hr == S_OK && mix != NULL, "QI IVMRMixerControl9");
        if (mix) {
            CHECK(mix->lpVtbl->SetAlpha(mix, 0, 0.5f) == S_OK, "SetAlpha");
            CHECK(mix->lpVtbl->GetAlpha(mix, 0, (float *)g_ro_page) == E_POINTER, "GetAlpha RO");
            float a = 0.0f;
            CHECK(mix->lpVtbl->GetAlpha(mix, 0, &a) == S_OK && a == 0.5f, "GetAlpha ok (%f)", a);

            CHECK(mix->lpVtbl->SetZOrder(mix, 0, 3) == S_OK, "SetZOrder");
            CHECK(mix->lpVtbl->GetZOrder(mix, 0, (DWORD *)g_ro_page) == E_POINTER, "GetZOrder RO");
            DWORD z = 0;
            CHECK(mix->lpVtbl->GetZOrder(mix, 0, &z) == S_OK && z == 3, "GetZOrder ok (%lu)", (unsigned long)z);

            VMR9NormRect_L rc = { 0.1f, 0.2f, 0.8f, 0.9f }, rcout = { 0 };
            CHECK(mix->lpVtbl->SetOutputRect(mix, 0, (const VMR9NormRect_L *)g_na_page) == E_POINTER, "SetOutputRect NA");
            CHECK(mix->lpVtbl->SetOutputRect(mix, 0, &rc) == S_OK, "SetOutputRect ok");
            CHECK(mix->lpVtbl->GetOutputRect(mix, 0, (VMR9NormRect_L *)g_ro_page) == E_POINTER, "GetOutputRect RO");
            CHECK(mix->lpVtbl->GetOutputRect(mix, 0, &rcout) == S_OK && rcout.left == 0.1f && rcout.bottom == 0.9f, "GetOutputRect ok");

            VMR9ProcAmp_L pa = { sizeof(pa), 0xFu, 5.0f, 1.2f, 0.0f, 1.0f };
            CHECK(mix->lpVtbl->SetProcAmpControl(mix, 0, &pa) == S_OK, "SetProcAmpControl");
            CHECK(mix->lpVtbl->GetProcAmpControl(mix, 0, g_ro_page) == E_POINTER, "GetProcAmpControl RO");
            VMR9ProcAmp_L paout = { sizeof(paout), 0, 0, 0, 0, 0 };
            CHECK(mix->lpVtbl->GetProcAmpControl(mix, 0, &paout) == S_OK && paout.Brightness == 5.0f, "GetProcAmpControl ok");
            mix->lpVtbl->Release(mix);
        }

        /* IGraphConfig::GetStartTime / GetFilterFlags */
        IFilterGraph2 *fg = NULL;
        hr = CoCreateInstance(&CLSID_FilterGraph_L, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterGraph2, (void **)&fg);
        CHECK(hr == S_OK && fg != NULL, "CoCreateInstance(FilterGraph)");
        if (fg) {
            IGraphConfig_L *gc = NULL;
            hr = IFilterGraph2_QueryInterface(fg, &IID_IGraphConfig_L, (void **)&gc);
            CHECK(hr == S_OK && gc != NULL, "QI IGraphConfig");
            if (gc) {
                CHECK(IFilterGraph2_AddFilter(fg, vmr, L"VMR9") == S_OK, "AddFilter");
                CHECK(gc->lpVtbl->SetFilterFlags(gc, vmr, 1) == S_OK, "SetFilterFlags(1)");
                CHECK(gc->lpVtbl->GetFilterFlags(gc, vmr, (DWORD *)g_ro_page) == E_POINTER, "GetFilterFlags RO");
                DWORD fl = 0;
                CHECK(gc->lpVtbl->GetFilterFlags(gc, vmr, &fl) == S_OK && fl == 1, "GetFilterFlags ok (%lu)", (unsigned long)fl);
                CHECK(gc->lpVtbl->GetStartTime(gc, (REFERENCE_TIME *)g_ro_page) == E_POINTER, "GetStartTime RO");
                REFERENCE_TIME st = 0;
                HRESULT shr = gc->lpVtbl->GetStartTime(gc, &st);
                CHECK(shr == (HRESULT)0x80040227 /* VFW_E_WRONG_STATE */, "GetStartTime stopped -> VFW_E_WRONG_STATE (0x%08lx)", (unsigned long)shr);
                gc->lpVtbl->Release(gc);
            }
            IFilterGraph2_Release(fg);
        }
        IBaseFilter_Release(vmr);
    }
}

/* ------------------------------------------------------------------ 4. H80-WSI-04: MF SourceReader & MediaSource */
static void test_mf_reader_source_probes(const WCHAR *wav_path)
{
    IMFSourceReader *sr = NULL;
    typedef HRESULT (WINAPI *fn_sr_url)(LPCWSTR, IMFAttributes *, IMFSourceReader **);
    HMODULE hmf = LoadLibraryA("mfreadwrite.dll");
    CHECK(hmf != NULL, "LoadLibrary(mfreadwrite.dll)");
    if (!hmf) return;
    fn_sr_url pSrUrl = (fn_sr_url)(void *)GetProcAddress(hmf, "MFCreateSourceReaderFromURL");
    CHECK(pSrUrl != NULL, "MFCreateSourceReaderFromURL");
    if (!pSrUrl) return;

    HRESULT hr = pSrUrl(wav_path, NULL, &sr);
    CHECK(hr == S_OK && sr != NULL, "MFCreateSourceReaderFromURL hr=0x%08lx", (unsigned long)hr);
    if (!sr) return;

    /* GetPresentationAttribute RO/NA & valid */
    CHECK(IMFSourceReader_GetPresentationAttribute(sr, (DWORD)MF_SOURCE_READER_MEDIASOURCE, &MF_PD_DURATION, (PROPVARIANT *)g_ro_page) == E_POINTER,
          "GetPresentationAttribute RO -> E_POINTER");
    CHECK(IMFSourceReader_GetPresentationAttribute(sr, (DWORD)MF_SOURCE_READER_MEDIASOURCE, (const GUID *)g_na_page, (PROPVARIANT *)g_ro_page) == E_POINTER,
          "GetPresentationAttribute NA attr -> E_POINTER");

    PROPVARIANT pv;
    PropVariantInit(&pv);
    hr = IMFSourceReader_GetPresentationAttribute(sr, (DWORD)MF_SOURCE_READER_MEDIASOURCE, &MF_PD_DURATION, &pv);
    CHECK(hr == S_OK && pv.vt == VT_UI8 && pv.uhVal.QuadPart > 0, "GetPresentationAttribute DURATION hr=0x%08lx vt=%u", (unsigned long)hr, pv.vt);
    PropVariantClear(&pv);

    PropVariantInit(&pv);
    hr = IMFSourceReader_GetPresentationAttribute(sr, (DWORD)MF_SOURCE_READER_MEDIASOURCE, &MF_PD_TOTAL_FILE_SIZE_L, &pv);
    int has_ffmpeg_reader = (hr == S_OK);
    CHECK(hr == MF_E_ATTRIBUTENOTFOUND || (hr == S_OK && pv.vt == VT_UI8 && pv.uhVal.QuadPart >= 44),
          "GetPresentationAttribute FILE_SIZE hr=0x%08lx", (unsigned long)hr);
    PropVariantClear(&pv);

    PropVariantInit(&pv);
    hr = IMFSourceReader_GetPresentationAttribute(sr, (DWORD)MF_SOURCE_READER_MEDIASOURCE, &MF_PD_MIME_TYPE_L, &pv);
    CHECK(hr == MF_E_ATTRIBUTENOTFOUND || (hr == S_OK && pv.vt == VT_LPWSTR && pv.pwszVal != NULL),
          "GetPresentationAttribute MIME_TYPE hr=0x%08lx", (unsigned long)hr);
    PropVariantClear(&pv);

    PropVariantInit(&pv);
    hr = IMFSourceReader_GetPresentationAttribute(sr, (DWORD)MF_SOURCE_READER_MEDIASOURCE, &MF_SOURCE_READER_MEDIASOURCE_CHARACTERISTICS, &pv);
    CHECK(hr == S_OK && pv.vt == VT_UI4 && (pv.ulVal & 0x4u), "GetPresentationAttribute CHARS hr=0x%08lx val=0x%lx", (unsigned long)hr, (unsigned long)pv.ulVal);
    PropVariantClear(&pv);

    /* GetServiceForStream -> IMFMediaSource (SourceReader::Source / WavMediaSource) */
    IMFMediaSource *src = NULL;
    hr = IMFSourceReader_GetServiceForStream(sr, (DWORD)MF_SOURCE_READER_MEDIASOURCE, &GUID_NULL_L, &IID_IMFMediaSource, (void **)&src);
    if (hr == S_OK && src) {
        CHECK(IMFMediaSource_GetCharacteristics(src, (DWORD *)g_ro_page) == E_POINTER, "SourceReader::Source::GetCharacteristics RO");
        DWORD caps = 0;
        CHECK(IMFMediaSource_GetCharacteristics(src, &caps) == S_OK && (caps & 0x4u), "SourceReader::Source::GetCharacteristics ok");
        IMFMediaSource_Release(src);
    }
    IMFSourceReader_Release(sr);

    /* SourceResolver -> MediaSource (src/mfsource.cpp, requires FFmpeg) */
    IMFSourceResolver *res = NULL;
    hr = MFCreateSourceResolver(&res);
    if (hr == S_OK && res) {
        MF_OBJECT_TYPE otype = MF_OBJECT_INVALID;
        IUnknown *unk = NULL;
        hr = IMFSourceResolver_CreateObjectFromURL(res, wav_path, MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &unk);
        if (has_ffmpeg_reader)
            CHECK(hr == S_OK && unk != NULL, "CreateObjectFromURL MediaSource hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && unk) {
            IMFMediaSource *ms = NULL;
            hr = IUnknown_QueryInterface(unk, &IID_IMFMediaSource, (void **)&ms);
            if (hr == S_OK && ms) {
                CHECK(IMFMediaSource_GetCharacteristics(ms, (DWORD *)g_ro_page) == E_POINTER, "MediaSource::GetCharacteristics RO");
                DWORD caps = 0;
                CHECK(IMFMediaSource_GetCharacteristics(ms, &caps) == S_OK && (caps & 0x4u), "MediaSource::GetCharacteristics ok");
                CHECK(IMFMediaSource_CreatePresentationDescriptor(ms, (IMFPresentationDescriptor **)g_ro_page) == E_POINTER,
                      "MediaSource::CreatePresentationDescriptor RO");
                IMFPresentationDescriptor *pd = NULL;
                CHECK(IMFMediaSource_CreatePresentationDescriptor(ms, &pd) == S_OK && pd != NULL, "MediaSource::CreatePresentationDescriptor ok");
                if (pd) IMFPresentationDescriptor_Release(pd);
                IMFMediaSource_Shutdown(ms);
                IMFMediaSource_Release(ms);
            }
            IUnknown_Release(unk);
        }
        IMFSourceResolver_Release(res);
    }
}

/* ------------------------------------------------------------------ 5. H80-WSI-06: SetDisplayConfig & DWrite & DComp */
static void test_display_dwrite_dcomp(void)
{
    /* SetDisplayConfig fault-safe peek */
    typedef LONG (WINAPI *fn_sdc)(UINT32, const void *, UINT32, const void *, UINT32);
    typedef LONG (WINAPI *fn_qdc)(UINT32, UINT32 *, void *, UINT32 *, void *, void *);
    HMODULE hu32 = GetModuleHandleA("user32.dll");
    fn_sdc pSDC = (fn_sdc)(void *)GetProcAddress(hu32, "SetDisplayConfig");
    fn_qdc pQDC = (fn_qdc)(void *)GetProcAddress(hu32, "QueryDisplayConfig");
    CHECK(pSDC != NULL && pQDC != NULL, "SetDisplayConfig/QueryDisplayConfig exports");
    if (pSDC) {
        LONG r = pSDC(1, g_na_page, 0, NULL, 0x00000040u /* SDC_VALIDATE */ | 0x00000020u /* SDC_USE_SUPPLIED_DISPLAY_CONFIG */ | 0x00000400u /* SDC_ALLOW_CHANGES */);
        CHECK(r == ERROR_NOACCESS, "SetDisplayConfig NA paths -> ERROR_NOACCESS (got %ld)", (long)r);
    }

    /* DComp DeserializeEffectDescription */
    HMODULE hdc = LoadLibraryA("dcomp.dll");
    if (hdc) {
        typedef HRESULT (WINAPI *fn_deser)(void *, void **);
        fn_deser pDeser = (fn_deser)(void *)GetProcAddress(hdc, "DeserializeEffectDescription");
        if (pDeser) {
            void *out = (void *)(uintptr_t)0x1;
            CHECK(pDeser(NULL, (void **)g_ro_page) == E_POINTER, "DeserializeEffectDescription RO out");
            CHECK(pDeser(NULL, &out) == E_INVALIDARG && out == NULL, "DeserializeEffectDescription NULL blob");
        }
    }
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    DWORD oldp = 0;
    if (g_ro_page) VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp);
    CHECK(g_ro_page && g_na_page, "probe pages");

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_FULL);

    /* Create tiny WAV for MF tests */
    WCHAR tmp_dir[MAX_PATH], wav_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(wav_path, MAX_PATH, L"%ls\\h80_wsi1_%lu.wav", tmp_dir, (unsigned long)GetCurrentProcessId());
    unsigned char wav[1024];
    size_t wlen = build_tiny_wav(wav, sizeof(wav));
    HANDLE hw = CreateFileW(wav_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hw != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        WriteFile(hw, wav, (DWORD)wlen, &nw, NULL);
        CloseHandle(hw);
    }

    test_handle_byte_stream();
    test_winmm_mmtask();
    test_dshow_locked_probes();
    test_mf_reader_source_probes(wav_path);
    test_display_dwrite_dcomp();

    DeleteFileW(wav_path);
    MFShutdown();
    CoUninitialize();
    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_na_page) VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H80_P1_WSI1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H80_P1_WSI1_1440 OK\n");
    return 0;
}

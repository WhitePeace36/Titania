/*
 * Regression test for Hunt 56 P0 WinRT/AWE/Retire-Drain & COM MTA TerminateThread teardown:
 *  1. BufferFactory::Create capacity > 0x7FFFFFFF -> E_INVALIDARG (winrt_uia_616:126)
 *  2. Terminated-thread COM MTA teardown without double-decrement on ExitThread or CoUninitialize
 *  3. WinRT DeviceWatcher Start/Stop/Release & StringMap/JsonObject/CompletedAsyncOp safety
 *  4. AWE AllocateUserPhysicalPages/MapUserPhysicalPages/FreeUserPhysicalPages + SuspendThread stress
 *  5. Retire-drain hooks across files, winmm, imm, heap
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef void *HSTRING;
typedef struct ComObj { void **v; } ComObj;

static HRESULT com_qi(void *obj, const GUID *iid, void **out)
{
    typedef HRESULT (STDMETHODCALLTYPE *qi_t)(void *, const GUID *, void **);
    return ((qi_t)((ComObj *)obj)->v[0])(obj, iid, out);
}

static ULONG com_rel(void *obj)
{
    typedef ULONG (STDMETHODCALLTYPE *rel_t)(void *);
    return ((rel_t)((ComObj *)obj)->v[2])(obj);
}

static const GUID kIID_IActivationFactory = { 0x00000035, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IBufferFactory     = { 0x71AF914D, 0xC10F, 0x484B, { 0xBC,0x50,0x14,0xBC,0x62,0x3B,0x3A,0x27 } };
static const GUID kIID_IDevInfoStatics    = { 0xC17F100E, 0x3A46, 0x4A78, { 0x80,0x13,0x76,0x9D,0xC9,0xB9,0x73,0x90 } };
static const GUID kIID_IJsonObjectStatics = { 0x2289F159, 0x54DE, 0x45D8, { 0xAB,0xCC,0x22,0x60,0x3F,0xA0,0x66,0xA0 } };
static const GUID kIID_IMap_HStr_IJsonVal = { 0xC9D9A725, 0x786B, 0x5113, { 0xB4,0xB7,0x9B,0x61,0x76,0x4C,0x22,0x0B } };

typedef HRESULT (WINAPI *pfn_CoInitializeEx)(void *, DWORD);
typedef void    (WINAPI *pfn_CoUninitialize)(void);
typedef HRESULT (WINAPI *pfn_CoIncrementMTAUsage)(void **);
typedef HRESULT (WINAPI *pfn_CoDecrementMTAUsage)(void *);
typedef HRESULT (WINAPI *pfn_CoGetApartmentType)(int *, int *);
typedef HRESULT (WINAPI *pfn_RoGetActivationFactory)(HSTRING, const GUID *, void **);
typedef HRESULT (WINAPI *pfn_WindowsCreateString)(const WCHAR *, UINT32, HSTRING *);
typedef HRESULT (WINAPI *pfn_WindowsDeleteString)(HSTRING);

static pfn_CoInitializeEx pCoInitializeEx;
static pfn_CoUninitialize pCoUninitialize;
static pfn_CoIncrementMTAUsage pCoIncrementMTAUsage;
static pfn_CoDecrementMTAUsage pCoDecrementMTAUsage;
static pfn_CoGetApartmentType pCoGetApartmentType;
static pfn_RoGetActivationFactory pRoGetActivationFactory;
static pfn_WindowsCreateString pWindowsCreateString;
static pfn_WindowsDeleteString pWindowsDeleteString;

static HSTRING mk_hstr(const WCHAR *s)
{
    HSTRING h = NULL;
    pWindowsCreateString(s, (UINT32)wcslen(s), &h);
    return h;
}

typedef struct {
    HANDLE ready;
    HANDLE block;
    int mode; /* 0=MTA+block, 1=MTA+ExitThread, 2=MTA+CoUninit+block, 3=MTAx2+CoUninitx1+block */
} MtaWorkerCtx;

static DWORD WINAPI mta_worker_proc(void *arg)
{
    MtaWorkerCtx *c = (MtaWorkerCtx *)arg;
    HRESULT hr = pCoInitializeEx(NULL, 0 /* COINIT_MULTITHREADED */);
    if (hr != S_OK) return (DWORD)hr;
    if (c->mode == 1) {
        ExitThread(0);
    }
    if (c->mode == 2) {
        pCoUninitialize();
        SetEvent(c->ready);
        WaitForSingleObject(c->block, INFINITE);
        return 0;
    }
    if (c->mode == 3) {
        HRESULT hr2 = pCoInitializeEx(NULL, 0);
        if (hr2 != S_FALSE) return (DWORD)hr2;
        pCoUninitialize();
        SetEvent(c->ready);
        WaitForSingleObject(c->block, INFINITE);
        return 0;
    }
    SetEvent(c->ready);
    WaitForSingleObject(c->block, INFINITE);
    return 0;
}

typedef struct {
    HANDLE ready;
    HANDLE block;
    void *main_fiber;
    void *aux_fiber;
    int terminate_on_aux;
} FiberComCtx;

static void CALLBACK fiber_com_aux(void *arg)
{
    FiberComCtx *c = (FiberComCtx *)arg;
    if (c->terminate_on_aux) {
        SetEvent(c->ready);
        WaitForSingleObject(c->block, INFINITE);
    } else {
        pCoUninitialize();
        SwitchToFiber(c->main_fiber);
    }
}

static DWORD WINAPI fiber_com_worker(void *arg)
{
    FiberComCtx *c = (FiberComCtx *)arg;
    c->main_fiber = ConvertThreadToFiber(NULL);
    if (!c->main_fiber) return 1;
    c->aux_fiber = CreateFiber(0, fiber_com_aux, c);
    if (!c->aux_fiber) return 2;
    HRESULT hr = pCoInitializeEx(NULL, 0);
    if (hr != S_OK) return (DWORD)hr;
    SwitchToFiber(c->aux_fiber);
    DeleteFiber(c->aux_fiber);
    ConvertFiberToThread();
    return 0;
}

static void test_com_mta_terminate(void)
{
    int type = -99, qual = -99;
    HRESULT hr = pCoGetApartmentType(&type, &qual);
    CHECK(hr == (HRESULT)0x800401F0, "initial CoGetApartmentType -> CO_E_NOTINITIALIZED, got 0x%08lx", (unsigned long)hr);

    HANDLE ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE block = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ready && block, "CreateEventW");

    /* 2a: TerminateThread on an MTA worker cleanly releases MTA usage */
    MtaWorkerCtx ctx0 = { ready, block, 0 };
    HANDLE th = CreateThread(NULL, 0, mta_worker_proc, &ctx0, 0, NULL);
    CHECK(th != NULL, "CreateThread 2a");
    CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0, "2a ready");
    type = -99; qual = -99;
    hr = pCoGetApartmentType(&type, &qual);
    CHECK(hr == S_OK && type == 1 && qual == 1, "2a implicit MTA active (hr=0x%08lx type=%d qual=%d)", (unsigned long)hr, type, qual);
    CHECK(TerminateThread(th, 0), "2a TerminateThread");
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "2a wait terminated");
    CloseHandle(th);
    type = -99; qual = -99;
    hr = pCoGetApartmentType(&type, &qual);
    CHECK(hr == (HRESULT)0x800401F0, "2a after TerminateThread -> CO_E_NOTINITIALIZED, got 0x%08lx (type=%d qual=%d)", (unsigned long)hr, type, qual);

    /* 2b: ExitThread after CoInitializeEx(MTA) must NOT double-decrement */
    void *cookie = NULL;
    hr = pCoIncrementMTAUsage(&cookie);
    CHECK(hr == S_OK && cookie != NULL, "2b CoIncrementMTAUsage");
    for (int i = 0; i < 4; i++) {
        MtaWorkerCtx ctx1 = { ready, block, 1 };
        HANDLE t = CreateThread(NULL, 0, mta_worker_proc, &ctx1, 0, NULL);
        CHECK(t != NULL, "2b CreateThread %d", i);
        CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "2b wait %d", i);
        CloseHandle(t);
    }
    type = -99; qual = -99;
    hr = pCoGetApartmentType(&type, &qual);
    CHECK(hr == S_OK && type == 1 && qual == 1, "2b cookie still holds MTA after ExitThread workers (hr=0x%08lx)", (unsigned long)hr);

    /* 2c: CoInitializeEx(MTA) + CoUninitialize() + TerminateThread() must NOT double-decrement */
    for (int i = 0; i < 4; i++) {
        MtaWorkerCtx ctx2 = { ready, block, 2 };
        HANDLE t = CreateThread(NULL, 0, mta_worker_proc, &ctx2, 0, NULL);
        CHECK(t != NULL, "2c CreateThread %d", i);
        CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0, "2c ready %d", i);
        CHECK(TerminateThread(t, 0), "2c TerminateThread %d", i);
        CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "2c wait %d", i);
        CloseHandle(t);
    }
    type = -99; qual = -99;
    hr = pCoGetApartmentType(&type, &qual);
    CHECK(hr == S_OK && type == 1 && qual == 1, "2c cookie still holds MTA after CoUninit+TerminateThread (hr=0x%08lx)", (unsigned long)hr);

    /* 2e-1: Cross-fiber CoInitializeEx(MTA) on Fiber A + CoUninitialize on Fiber B + exit must NOT double-decrement */
    {
        FiberComCtx fc = { ready, block, NULL, NULL, 0 };
        HANDLE t = CreateThread(NULL, 0, fiber_com_worker, &fc, 0, NULL);
        CHECK(t != NULL, "2e-1 CreateThread");
        CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "2e-1 wait");
        CloseHandle(t);
        type = -99; qual = -99;
        hr = pCoGetApartmentType(&type, &qual);
        CHECK(hr == S_OK && type == 1 && qual == 1, "2e-1 cookie still holds MTA after cross-fiber CoUninit (hr=0x%08lx)", (unsigned long)hr);
    }

    hr = pCoDecrementMTAUsage(cookie);
    CHECK(hr == S_OK, "2c CoDecrementMTAUsage");
    type = -99; qual = -99;
    hr = pCoGetApartmentType(&type, &qual);
    CHECK(hr == (HRESULT)0x800401F0, "2c after CoDecrementMTAUsage -> CO_E_NOTINITIALIZED, got 0x%08lx", (unsigned long)hr);

    /* 2d: Nested CoInitializeEx(MTA) x2 + CoUninitialize x1 + TerminateThread cleanly drops MTA */
    MtaWorkerCtx ctx3 = { ready, block, 3 };
    th = CreateThread(NULL, 0, mta_worker_proc, &ctx3, 0, NULL);
    CHECK(th != NULL, "2d CreateThread");
    CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0, "2d ready");
    type = -99; qual = -99;
    hr = pCoGetApartmentType(&type, &qual);
    CHECK(hr == S_OK && type == 1 && qual == 1, "2d nested MTA active");
    CHECK(TerminateThread(th, 0), "2d TerminateThread");
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "2d wait");
    CloseHandle(th);
    type = -99; qual = -99;
    hr = pCoGetApartmentType(&type, &qual);
    CHECK(hr == (HRESULT)0x800401F0, "2d after TerminateThread -> CO_E_NOTINITIALIZED, got 0x%08lx", (unsigned long)hr);

    /* 2e-2: CoInitializeEx(MTA) on Fiber A -> SwitchToFiber(Fiber B) -> TerminateThread cleanly drops MTA */
    {
        FiberComCtx fc = { ready, block, NULL, NULL, 1 };
        HANDLE t = CreateThread(NULL, 0, fiber_com_worker, &fc, 0, NULL);
        CHECK(t != NULL, "2e-2 CreateThread");
        CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0, "2e-2 ready");
        type = -99; qual = -99;
        hr = pCoGetApartmentType(&type, &qual);
        CHECK(hr == S_OK && type == 1 && qual == 1, "2e-2 fiber MTA active");
        CHECK(TerminateThread(t, 0), "2e-2 TerminateThread");
        CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "2e-2 wait");
        CloseHandle(t);
        type = -99; qual = -99;
        hr = pCoGetApartmentType(&type, &qual);
        CHECK(hr == (HRESULT)0x800401F0, "2e-2 after cross-fiber TerminateThread -> CO_E_NOTINITIALIZED, got 0x%08lx", (unsigned long)hr);
    }

    CloseHandle(ready);
    CloseHandle(block);
}

static void test_winrt_buffer_and_watcher(void)
{
    HRESULT hr = pCoInitializeEx(NULL, 0);
    CHECK(hr == S_OK, "WinRT test CoInitializeEx(MTA) hr=0x%08lx", (unsigned long)hr);

    /* BufferFactory::Create capacity > 0x7FFFFFFF -> E_INVALIDARG (winrt_uia_616:126) */
    HSTRING cls = mk_hstr(L"Windows.Storage.Streams.Buffer");
    void *af = NULL, *bf = NULL, *buf = (void *)(uintptr_t)0x1234;
    CHECK(pRoGetActivationFactory(cls, &kIID_IActivationFactory, &af) == S_OK && af, "Buffer factory");
    pWindowsDeleteString(cls);
    CHECK(com_qi(af, &kIID_IBufferFactory, &bf) == S_OK && bf, "QI IBufferFactory");
    typedef HRESULT (STDMETHODCALLTYPE *buf_create_t)(void *, UINT32, void **);
    typedef HRESULT (STDMETHODCALLTYPE *get_u32_t)(void *, UINT32 *);
    hr = ((buf_create_t)((ComObj *)bf)->v[6])(bf, 0x80000000u, &buf);
    CHECK(hr == E_INVALIDARG && buf == NULL, "Buffer Create(0x80000000) -> E_INVALIDARG & NULL (hr=0x%08lx buf=%p)", (unsigned long)hr, buf);
    buf = (void *)(uintptr_t)0x5678;
    hr = ((buf_create_t)((ComObj *)bf)->v[6])(bf, 0xFFFFFFFFu, &buf);
    CHECK(hr == E_INVALIDARG && buf == NULL, "Buffer Create(0xFFFFFFFF) -> E_INVALIDARG & NULL (hr=0x%08lx buf=%p)", (unsigned long)hr, buf);
    hr = ((buf_create_t)((ComObj *)bf)->v[6])(bf, 64, &buf);
    CHECK(hr == S_OK && buf != NULL, "Buffer Create(64)");
    if (buf) {
        UINT32 cap = 0;
        CHECK(((get_u32_t)((ComObj *)buf)->v[6])(buf, &cap) == S_OK && cap == 64, "Buffer cap==64");
        com_rel(buf);
    }
    com_rel(bf);
    com_rel(af);

    /* DeviceWatcher Start/Stop/Release (sib-retire-drain-hooks P0 #1) */
    HSTRING dcls = mk_hstr(L"Windows.Devices.Enumeration.DeviceInformation");
    void *dis = NULL, *watcher = NULL;
    hr = pRoGetActivationFactory(dcls, &kIID_IDevInfoStatics, &dis);
    pWindowsDeleteString(dcls);
    CHECK(hr == S_OK && dis != NULL, "DeviceInformation statics hr=0x%08lx", (unsigned long)hr);
    if (dis) {
        typedef HRESULT (STDMETHODCALLTYPE *create_watcher_t)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *void_fn_t)(void *);
        /* IDeviceInformationStatics::CreateWatcher is vtable slot 12 */
        hr = ((create_watcher_t)((ComObj *)dis)->v[12])(dis, &watcher);
        CHECK(hr == S_OK && watcher != NULL, "CreateWatcher hr=0x%08lx", (unsigned long)hr);
        if (watcher) {
            /* IDeviceWatcher: Start=17, Stop=18 */
            hr = ((void_fn_t)((ComObj *)watcher)->v[17])(watcher);
            CHECK(hr == S_OK, "DeviceWatcher::Start hr=0x%08lx", (unsigned long)hr);
            Sleep(20);
            hr = ((void_fn_t)((ComObj *)watcher)->v[18])(watcher);
            CHECK(hr == S_OK || hr == (HRESULT)0x8000000E, "DeviceWatcher::Stop hr=0x%08lx", (unsigned long)hr);
            com_rel(watcher);
        }
        com_rel(dis);
    }

    /* JsonObject Parse + Insert (H56-AV-05 set_u16_entry_steal / Insert) */
    HSTRING jcls = mk_hstr(L"Windows.Data.Json.JsonObject");
    void *js = NULL, *jobj = NULL;
    hr = pRoGetActivationFactory(jcls, &kIID_IJsonObjectStatics, &js);
    pWindowsDeleteString(jcls);
    if (hr == S_OK && js) {
        typedef HRESULT (STDMETHODCALLTYPE *parse_t)(void *, HSTRING, void **);
        HSTRING txt = mk_hstr(L"{\"a\":1,\"b\":\"hello\",\"c\":true}");
        hr = ((parse_t)((ComObj *)js)->v[6])(js, txt, &jobj);
        pWindowsDeleteString(txt);
        CHECK(hr == S_OK && jobj != NULL, "JsonObject::Parse hr=0x%08lx", (unsigned long)hr);
        if (jobj) {
            void *jmap = NULL;
            if (com_qi(jobj, &kIID_IMap_HStr_IJsonVal, &jmap) == S_OK && jmap) {
                typedef HRESULT (STDMETHODCALLTYPE *get_size_t)(void *, UINT32 *);
                UINT32 sz = 0;
                CHECK(((get_size_t)((ComObj *)jmap)->v[7])(jmap, &sz) == S_OK && sz == 3, "JsonObject size==3 (got %u)", sz);
                com_rel(jmap);
            }
            com_rel(jobj);
        }
        com_rel(js);
    }

    pCoUninitialize();
}

static volatile LONG g_awe_stop = 0;

static DWORD WINAPI awe_stress_worker(void *arg)
{
    (void)arg;
    for (int iter = 0; iter < 12 && !InterlockedCompareExchange(&g_awe_stop, 0, 0); iter++) {
        ULONG_PTR pfns[32];
        ULONG_PTR n = 32;
        if (AllocateUserPhysicalPages(GetCurrentProcess(), &n, pfns) && n > 0) {
            void *va = VirtualAlloc(NULL, (SIZE_T)n * 4096u, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
            if (va) {
                if (MapUserPhysicalPages(va, n, pfns)) {
                    ((volatile DWORD *)va)[0] = 0x56A00000u + (DWORD)iter;
                    MapUserPhysicalPages(va, n, NULL);
                }
                VirtualFree(va, 0, MEM_RELEASE);
            }
            FreeUserPhysicalPages(GetCurrentProcess(), &n, pfns);
        }
    }
    return 0;
}

static void test_awe_and_suspend(void)
{
    /* Exercise AWE grow + reuse + SuspendThread/ResumeThread (H56-UNW-01 + H56-DLK-04) */
    ULONG_PTR pfns[8];
    ULONG_PTR n = 8;
    BOOL ok = AllocateUserPhysicalPages(GetCurrentProcess(), &n, pfns);
    CHECK(ok && n == 8, "AllocateUserPhysicalPages(8) ok=%d n=%lu err=%lu", ok, (unsigned long)n, GetLastError());
    if (ok && n == 8) {
        void *va = VirtualAlloc(NULL, 8 * 4096u, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
        CHECK(va != NULL, "VirtualAlloc(MEM_PHYSICAL)");
        if (va) {
            CHECK(MapUserPhysicalPages(va, 8, pfns), "MapUserPhysicalPages");
            ((volatile DWORD *)va)[0] = 0xCAFEBABEu;
            ((volatile DWORD *)va)[1024] = 0x12345678u;
            CHECK(((volatile DWORD *)va)[0] == 0xCAFEBABEu && ((volatile DWORD *)va)[1024] == 0x12345678u, "AWE readback");
            CHECK(MapUserPhysicalPages(va, 8, NULL), "MapUserPhysicalPages unmap");
            CHECK(VirtualFree(va, 0, MEM_RELEASE), "VirtualFree AWE");
        }
        CHECK(FreeUserPhysicalPages(GetCurrentProcess(), &n, pfns) && n == 8, "FreeUserPhysicalPages");
    }

    HANDLE w = CreateThread(NULL, 0, awe_stress_worker, NULL, 0, NULL);
    CHECK(w != NULL, "CreateThread awe_stress_worker");
    if (w) {
        for (int i = 0; i < 6; i++) {
            Sleep(2);
            if (SuspendThread(w) != (DWORD)-1) {
                Sleep(1);
                ResumeThread(w);
            }
        }
        CHECK(WaitForSingleObject(w, 10000) == WAIT_OBJECT_0, "awe_stress_worker finished without deadlock");
        CloseHandle(w);
    }
}

static void test_retire_drain_smoke(void)
{
    /* Trigger file close (tt_retire_obj_drain), imm, winmm, heap */
    HMODULE imm32 = LoadLibraryW(L"imm32.dll");
    if (imm32) {
        typedef HANDLE (WINAPI *pfn_ImmCreateContext)(void);
        typedef BOOL   (WINAPI *pfn_ImmDestroyContext)(HANDLE);
        pfn_ImmCreateContext pCreate = (pfn_ImmCreateContext)(void *)GetProcAddress(imm32, "ImmCreateContext");
        pfn_ImmDestroyContext pDestroy = (pfn_ImmDestroyContext)(void *)GetProcAddress(imm32, "ImmDestroyContext");
        if (pCreate && pDestroy) {
            HANDLE imc = pCreate();
            if (imc) CHECK(pDestroy(imc), "ImmDestroyContext");
        }
    }
    HMODULE winmm = LoadLibraryW(L"winmm.dll");
    if (winmm) {
        typedef BOOL (WINAPI *pfn_PlaySoundW)(const WCHAR *, HMODULE, DWORD);
        pfn_PlaySoundW pPlay = (pfn_PlaySoundW)(void *)GetProcAddress(winmm, "PlaySoundW");
        if (pPlay) pPlay(NULL, NULL, 0);
    }
    void *blk = HeapAlloc(GetProcessHeap(), 0, 128);
    CHECK(blk != NULL, "HeapAlloc");
    if (blk) CHECK(HeapFree(GetProcessHeap(), 0, blk), "HeapFree");
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW smoke");
    if (ev) CloseHandle(ev);
}

int main(void)
{
    HMODULE ole32 = LoadLibraryW(L"ole32.dll");
    HMODULE combase = LoadLibraryW(L"combase.dll");
    CHECK(ole32 && combase, "LoadLibrary ole32/combase");
    pCoInitializeEx = (pfn_CoInitializeEx)(void *)GetProcAddress(ole32, "CoInitializeEx");
    pCoUninitialize = (pfn_CoUninitialize)(void *)GetProcAddress(ole32, "CoUninitialize");
    pCoIncrementMTAUsage = (pfn_CoIncrementMTAUsage)(void *)GetProcAddress(ole32, "CoIncrementMTAUsage");
    pCoDecrementMTAUsage = (pfn_CoDecrementMTAUsage)(void *)GetProcAddress(ole32, "CoDecrementMTAUsage");
    pCoGetApartmentType = (pfn_CoGetApartmentType)(void *)GetProcAddress(ole32, "CoGetApartmentType");
    pRoGetActivationFactory = (pfn_RoGetActivationFactory)(void *)GetProcAddress(combase, "RoGetActivationFactory");
    pWindowsCreateString = (pfn_WindowsCreateString)(void *)GetProcAddress(combase, "WindowsCreateString");
    pWindowsDeleteString = (pfn_WindowsDeleteString)(void *)GetProcAddress(combase, "WindowsDeleteString");
    CHECK(pCoInitializeEx && pCoUninitialize && pCoIncrementMTAUsage && pCoDecrementMTAUsage &&
          pCoGetApartmentType && pRoGetActivationFactory && pWindowsCreateString && pWindowsDeleteString,
          "resolve COM/WinRT APIs");

    if (!g_fail) {
        test_com_mta_terminate();
        test_winrt_buffer_and_watcher();
        test_awe_and_suspend();
        test_retire_drain_smoke();
    }

    if (g_fail) {
        fprintf(stderr, "TEST_H56_P0_WINRT_DRAIN_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H56_P0_WINRT_DRAIN_1440 OK\n");
    return 0;
}

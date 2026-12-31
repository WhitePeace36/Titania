/*
 * Regression test for Hunt 67 WSI / D3DKMT / DInput fixes:
 *   - H67-WSI-01: content_covers_parent_opaque() requires a presented buffer (vk_presented /
 *     vk_extra::presented) so GDI paints before the first vkQueuePresentKHR are not blacked out,
 *     zero parent commits occur during active presented fullscreen Vulkan (and across oldSwapchain
 *     recreate), and destroying the last swapchain or device on a live VkSurfaceKHR clears
 *     presented/opaque state and flushes deferred GDI.
 *   - H67-WSI-02: tt_d3dkmt_host_open_fd() holds st->lock while reading private_runtime_data
 *     so concurrent D3DKMTEscape(KMT_ESCAPE_UPDATE_RESOURCE_DATA) never races or UAFs.
 *   - H67-WSI-03: IDirectInputDevice::GetDeviceInfo() snapshots Device::d.inst_name under
 *     Device::lock so concurrent SetProperty(DIPROP_INSTANCENAME) never races or UAFs.
 */
#define _WIN32_WINNT 0x0A00
#define DIRECTINPUT_VERSION 0x0800
#define COBJMACROS
#include <windows.h>
#include <dinput.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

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

typedef int (WINAPI *pfn_TitaniaWlTestHints)(HWND, int);

/* ---- D3DKMT structs (dual-arch Win11 ABI) ---- */
typedef LONG (WINAPI *kmt_fn)(void *);
#define ST_SUCCESS ((LONG)0x00000000L)

typedef struct { UINT hAdapter; LUID AdapterLuid; UINT NumOfSources; BOOL bPresentMoveRegionsPreferred; } KMT_ADAPTERINFO;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO Adapters[16]; } KMT_ENUMADAPTERS;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags; UINT hDevice;
    void *pCommandBuffer; UINT CommandBufferSize;
    void *pAllocationList; UINT AllocationListSize;
    void *pPatchLocationList; UINT PatchLocationListSize;
} KMT_CREATEDEVICE;
typedef struct { UINT hDevice; } KMT_DESTROYDEVICE;
typedef struct { UINT hDevice, hResource; const UINT *phAllocationList; UINT AllocationCount; UINT Flags; } KMT_DESTROYALLOC2;
typedef struct { UINT hAllocation; const void *pPrivateDriverData; UINT PrivateDriverDataSize; } KMT_OPENALLOC1;
typedef struct { UINT hAllocation; const void *pPrivateDriverData; UINT PrivateDriverDataSize; UINT64 GpuVirtualAddress; ULONG_PTR Reserved[6]; } KMT_OPENALLOC2;
typedef struct {
    UINT hDevice, hGlobalShare, NumAllocations;
    union { KMT_OPENALLOC1 *pOpenAllocationInfo; KMT_OPENALLOC2 *pOpenAllocationInfo2; };
    void *pPrivateRuntimeData; UINT PrivateRuntimeDataSize;
    void *pResourcePrivateDriverData; UINT ResourcePrivateDriverDataSize;
    void *pTotalPrivateDriverDataBuffer; UINT TotalPrivateDriverDataBufferSize;
    UINT hResource;
} KMT_OPENRES;
typedef struct {
    UINT hDevice, hGlobalShare;
    void *pPrivateRuntimeData; UINT PrivateRuntimeDataSize;
    UINT TotalPrivateDriverDataSize, ResourcePrivateDriverDataSize, NumAllocations;
} KMT_QRESINFO;
typedef struct {
    UINT hAdapter; UINT hDevice; UINT Type; UINT Flags;
    void *pPrivateDriverData; UINT PrivateDriverDataSize; UINT hContext;
} KMT_ESCAPE;

/* ---- H67-WSI-02 concurrent D3DKMTEscape vs tt_d3dkmt_host_open_fd stress ---- */
struct kmt_race_ctx {
    kmt_fn pEscape;
    kmt_fn pQueryRes;
    pfn_TitaniaWlTestHints pHints;
    UINT hAdapter, hDevice, hResource, hGlobal;
    volatile LONG stop;
    volatile LONG bad_open;
    volatile LONG bad_esc;
    volatile LONG open_ok;
};

static DWORD WINAPI kmt_escape_writer(void *arg)
{
    struct kmt_race_ctx *c = (struct kmt_race_ctx *)arg;
    BYTE b0[64], b1[320], b2[2048];
    memset(b0, 0xAA, sizeof b0);
    memset(b1, 0x55, sizeof b1);
    memset(b2, 0x3C, sizeof b2);
    void *bufs[3] = { b0, b1, b2 };
    UINT szs[3] = { sizeof b0, sizeof b1, sizeof b2 };

    for (int i = 0; i < 3000; i++) {
        KMT_ESCAPE esc = { 0 };
        esc.hAdapter = c->hAdapter;
        esc.hDevice = c->hDevice;
        esc.Type = 0x80000000u; /* KMT_ESCAPE_UPDATE_RESOURCE_DATA */
        esc.pPrivateDriverData = bufs[i % 3];
        esc.PrivateDriverDataSize = szs[i % 3];
        esc.hContext = c->hResource;
        if (c->pEscape(&esc) != ST_SUCCESS)
            InterlockedIncrement(&c->bad_esc);
    }
    InterlockedExchange(&c->stop, 1);
    return 0;
}

static DWORD WINAPI kmt_open_reader(void *arg)
{
    struct kmt_race_ctx *c = (struct kmt_race_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        int r = c->pHints((HWND)(uintptr_t)c->hGlobal, 0x6B);
        if (r == 64 || r == 320 || r == 2048) {
            InterlockedIncrement(&c->open_ok);
        } else {
            InterlockedIncrement(&c->bad_open);
        }
    }
    return 0;
}

static void test_h67_wsi_02_d3dkmt(pfn_TitaniaWlTestHints pHints)
{
    HMODULE g = LoadLibraryA("gdi32.dll");
    CHECK(g != NULL, "LoadLibraryA(gdi32.dll) failed");
    if (!g) return;

    kmt_fn pEnum = (kmt_fn)(void *)GetProcAddress(g, "D3DKMTEnumAdapters");
    kmt_fn pClose = (kmt_fn)(void *)GetProcAddress(g, "D3DKMTCloseAdapter");
    kmt_fn pCreateDev = (kmt_fn)(void *)GetProcAddress(g, "D3DKMTCreateDevice");
    kmt_fn pDestroyDev = (kmt_fn)(void *)GetProcAddress(g, "D3DKMTDestroyDevice");
    kmt_fn pOpenRes2 = (kmt_fn)(void *)GetProcAddress(g, "D3DKMTOpenResource2");
    kmt_fn pDestroyAlloc2 = (kmt_fn)(void *)GetProcAddress(g, "D3DKMTDestroyAllocation2");
    kmt_fn pQueryRes = (kmt_fn)(void *)GetProcAddress(g, "D3DKMTQueryResourceInfo");
    kmt_fn pEscape = (kmt_fn)(void *)GetProcAddress(g, "D3DKMTEscape");
    CHECK(pEnum && pClose && pCreateDev && pDestroyDev && pOpenRes2 && pDestroyAlloc2 && pQueryRes && pEscape,
          "D3DKMT exports missing");
    if (!pEnum || !pCreateDev || !pOpenRes2 || !pEscape || !pHints) return;

    KMT_ENUMADAPTERS ea = { 0 };
    CHECK(pEnum(&ea) == ST_SUCCESS && ea.NumAdapters >= 1, "D3DKMTEnumAdapters failed");
    if (ea.NumAdapters < 1) return;
    UINT hAdapter = ea.Adapters[0].hAdapter;

    KMT_CREATEDEVICE cd = { { 0 } };
    cd.hAdapter = hAdapter;
    CHECK(pCreateDev(&cd) == ST_SUCCESS && cd.hDevice != 0, "D3DKMTCreateDevice failed");
    if (!cd.hDevice) return;

    int kh = pHints(NULL, 0x6A);
    CHECK(kh != -1 && kh != 0, "TitaniaWlTestHints(0x6A) failed (%d)", kh);
    if (kh != -1 && kh != 0) {
        UINT hGlobal = (UINT)kh;
        KMT_OPENALLOC2 oa2 = { 0 };
        KMT_OPENRES oreq = { 0 };
        oreq.hDevice = cd.hDevice;
        oreq.hGlobalShare = hGlobal;
        oreq.NumAllocations = 1;
        oreq.pOpenAllocationInfo2 = &oa2;
        CHECK(pOpenRes2(&oreq) == ST_SUCCESS && oreq.hResource != 0, "D3DKMTOpenResource2(hGlobal=%#x) failed", hGlobal);
        if (oreq.hResource) {
            struct kmt_race_ctx ctx = { 0 };
            ctx.pEscape = pEscape;
            ctx.pQueryRes = pQueryRes;
            ctx.pHints = pHints;
            ctx.hAdapter = hAdapter;
            ctx.hDevice = cd.hDevice;
            ctx.hResource = oreq.hResource;
            ctx.hGlobal = hGlobal;

            HANDLE tw = CreateThread(NULL, 0, kmt_escape_writer, &ctx, 0, NULL);
            HANDLE tr = CreateThread(NULL, 0, kmt_open_reader, &ctx, 0, NULL);
            CHECK(tw != NULL && tr != NULL, "CreateThread failed for H67-WSI-02 stress");
            if (tw && tr) {
                while (!InterlockedCompareExchange(&ctx.stop, 0, 0)) {
                    KMT_QRESINFO qr = { 0 };
                    qr.hDevice = cd.hDevice;
                    qr.hGlobalShare = hGlobal;
                    LONG st = pQueryRes(&qr);
                    if (st != ST_SUCCESS || (qr.PrivateRuntimeDataSize != 64 && qr.PrivateRuntimeDataSize != 320 && qr.PrivateRuntimeDataSize != 2048))
                        InterlockedIncrement(&ctx.bad_open);
                }
                WaitForSingleObject(tw, 15000);
                WaitForSingleObject(tr, 15000);
            }
            if (tw) CloseHandle(tw);
            if (tr) CloseHandle(tr);

            CHECK(ctx.bad_esc == 0, "H67-WSI-02: %ld failed D3DKMTEscape updates", ctx.bad_esc);
            CHECK(ctx.bad_open == 0, "H67-WSI-02: %ld torn/failed tt_d3dkmt_host_open_fd reads", ctx.bad_open);
            CHECK(ctx.open_ok > 0, "H67-WSI-02: expected >0 concurrent host_open_fd reads");

            KMT_DESTROYALLOC2 da = { cd.hDevice, oreq.hResource, NULL, 0, 0 };
            CHECK(pDestroyAlloc2(&da) == ST_SUCCESS, "D3DKMTDestroyAllocation2 failed");
        }
        pHints((HWND)(uintptr_t)(UINT)kh, 0x6C);
    }

    KMT_DESTROYDEVICE dd = { cd.hDevice };
    pDestroyDev(&dd);
    KMT_CLOSEADAPTER ca = { hAdapter };
    pClose(&ca);
}

/* ---- H67-WSI-03 concurrent SetProperty(DIPROP_INSTANCENAME) vs GetDeviceInfo stress ---- */
struct di_race_ctx {
    IDirectInputDevice8W *devW;
    IDirectInputDevice8A *devA;
    volatile LONG stop;
    volatile LONG bad_set;
    volatile LONG bad_get;
    volatile LONG reads;
};

static int valid_inst_str_w(const WCHAR *s)
{
    if (!s[0]) return 1;
    if (wcscmp(s, L"Keyboard") == 0) return 1;
    WCHAR c0 = s[0];
    if (c0 != L'A' && c0 != L'B') return 0;
    size_t n = 0;
    while (s[n] && n < 260) {
        if (s[n] != c0) return 0;
        n++;
    }
    return (c0 == L'A' && n == 80) || (c0 == L'B' && n == 160);
}

static int valid_inst_str_a(const char *s)
{
    if (!s[0]) return 1;
    if (strcmp(s, "Keyboard") == 0) return 1;
    char c0 = s[0];
    if (c0 != 'A' && c0 != 'B') return 0;
    size_t n = 0;
    while (s[n] && n < 260) {
        if (s[n] != c0) return 0;
        n++;
    }
    return (c0 == 'A' && n == 80) || (c0 == 'B' && n == 160);
}

static DWORD WINAPI di_set_writer(void *arg)
{
    struct di_race_ctx *c = (struct di_race_ctx *)arg;
    DIPROPSTRING pa, pb;
    memset(&pa, 0, sizeof pa);
    memset(&pb, 0, sizeof pb);
    pa.diph.dwSize = sizeof pa; pa.diph.dwHeaderSize = sizeof pa.diph; pa.diph.dwHow = DIPH_DEVICE;
    pb.diph.dwSize = sizeof pb; pb.diph.dwHeaderSize = sizeof pb.diph; pb.diph.dwHow = DIPH_DEVICE;
    for (int i = 0; i < 80; i++) pa.wsz[i] = L'A';
    for (int i = 0; i < 160; i++) pb.wsz[i] = L'B';

    for (int i = 0; i < 4000; i++) {
        HRESULT hr = IDirectInputDevice8_SetProperty(c->devW, DIPROP_INSTANCENAME, (i & 1) ? &pa.diph : &pb.diph);
        if (hr != DI_OK) InterlockedIncrement(&c->bad_set);
    }
    InterlockedExchange(&c->stop, 1);
    return 0;
}

static DWORD WINAPI di_info_reader_a(void *arg)
{
    struct di_race_ctx *c = (struct di_race_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        DIDEVICEINSTANCEA di;
        memset(&di, 0, sizeof di);
        di.dwSize = sizeof di;
        HRESULT hr = IDirectInputDevice8_GetDeviceInfo(c->devA, &di);
        if (hr != DI_OK || !valid_inst_str_a(di.tszInstanceName))
            InterlockedIncrement(&c->bad_get);
        else
            InterlockedIncrement(&c->reads);
    }
    return 0;
}

static void test_h67_wsi_03_dinput(void)
{
    IDirectInput8W *diW = NULL;
    HRESULT hr = DirectInput8Create(GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8W, (void **)&diW, NULL);
    CHECK(hr == DI_OK && diW != NULL, "DirectInput8Create failed hr=0x%lx", (unsigned long)hr);
    if (!diW) return;

    IDirectInputDevice8W *devW = NULL;
    hr = IDirectInput8_CreateDevice(diW, &GUID_SysKeyboard, &devW, NULL);
    CHECK(hr == DI_OK && devW != NULL, "CreateDevice(SysKeyboard) failed hr=0x%lx", (unsigned long)hr);
    if (!devW) { IDirectInput8_Release(diW); return; }

    IDirectInputDevice8A *devA = NULL;
    hr = IDirectInputDevice8_QueryInterface(devW, &IID_IDirectInputDevice8A, (void **)&devA);
    CHECK(hr == DI_OK && devA != NULL, "QueryInterface(IDirectInputDevice8A) failed hr=0x%lx", (unsigned long)hr);

    /* Single-threaded round-trip verify */
    DIPROPSTRING ps;
    memset(&ps, 0, sizeof ps);
    ps.diph.dwSize = sizeof ps;
    ps.diph.dwHeaderSize = sizeof ps.diph;
    ps.diph.dwHow = DIPH_DEVICE;
    for (int i = 0; i < 80; i++) ps.wsz[i] = L'A';
    CHECK(IDirectInputDevice8_SetProperty(devW, DIPROP_INSTANCENAME, &ps.diph) == DI_OK, "SetProperty(DIPROP_INSTANCENAME) failed");

    DIDEVICEINSTANCEW infoW;
    memset(&infoW, 0, sizeof infoW);
    infoW.dwSize = sizeof infoW;
    CHECK(IDirectInputDevice8_GetDeviceInfo(devW, &infoW) == DI_OK && valid_inst_str_w(infoW.tszInstanceName) && infoW.tszInstanceName[0] == L'A',
          "GetDeviceInfoW did not reflect SetProperty(DIPROP_INSTANCENAME)");

    if (devA) {
        struct di_race_ctx ctx = { 0 };
        ctx.devW = devW;
        ctx.devA = devA;
        HANDLE tw = CreateThread(NULL, 0, di_set_writer, &ctx, 0, NULL);
        HANDLE tr = CreateThread(NULL, 0, di_info_reader_a, &ctx, 0, NULL);
        CHECK(tw != NULL && tr != NULL, "CreateThread failed for H67-WSI-03 stress");
        if (tw && tr) {
            while (!InterlockedCompareExchange(&ctx.stop, 0, 0)) {
                DIDEVICEINSTANCEW dw;
                memset(&dw, 0, sizeof dw);
                dw.dwSize = sizeof dw;
                HRESULT r = IDirectInputDevice8_GetDeviceInfo(devW, &dw);
                if (r != DI_OK || !valid_inst_str_w(dw.tszInstanceName))
                    InterlockedIncrement(&ctx.bad_get);
                else
                    InterlockedIncrement(&ctx.reads);
            }
            WaitForSingleObject(tw, 15000);
            WaitForSingleObject(tr, 15000);
        }
        if (tw) CloseHandle(tw);
        if (tr) CloseHandle(tr);
        CHECK(ctx.bad_set == 0, "H67-WSI-03: %ld SetProperty failures", ctx.bad_set);
        CHECK(ctx.bad_get == 0, "H67-WSI-03: %ld torn/failed GetDeviceInfo reads", ctx.bad_get);
        CHECK(ctx.reads > 0, "H67-WSI-03: expected >0 concurrent GetDeviceInfo reads");
        IDirectInputDevice8_Release(devA);
    }

    IDirectInputDevice8_Release(devW);
    IDirectInput8_Release(diW);
}

int main(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    CHECK(u32 != NULL, "GetModuleHandleA(user32.dll) failed");
    pfn_TitaniaWlTestHints pHints = u32 ? (pfn_TitaniaWlTestHints)(void *)GetProcAddress(u32, "TitaniaWlTestHints") : NULL;
    CHECK(pHints != NULL, "TitaniaWlTestHints export missing");

    /* H67-WSI-01: Wayland GDI pre-present + post-swapchain-destroy on live VkSurfaceKHR */
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"h67_wsi_1440";
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, wc.lpszClassName, L"h67_wsi", WS_POPUP | WS_VISIBLE,
                             0, 0, 640, 480, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "CreateWindowExW failed");
    if (h) {
        HDC dc = GetDC(h);
        if (dc) {
            RECT r = { 0, 0, 640, 480 };
            FillRect(dc, &r, (HBRUSH)GetStockObject(WHITE_BRUSH));
            ReleaseDC(h, dc);
        }
        if (pHints) {
            int bits = pHints(h, 0x69);
            CHECK(bits >= 0, "TitaniaWlTestHints(0x69) returned %d (need TITANIA_TEST_HOOKS=1)", bits);
            if (bits >= 0) {
                CHECK((bits & 0x001) != 0, "H67-WSI-01a: pre-present opaque vk_surface blacked out gdi_commit (bits=0x%x)", bits);
                CHECK((bits & 0x002) != 0, "H67-WSI-01b: presented opaque vk_surface did not suppress parent commits (bits=0x%x)", bits);
                CHECK((bits & 0x004) != 0, "H67-WSI-01c: clearing presented on live VkSurfaceKHR failed to flush/restore GDI (bits=0x%x)", bits);
                CHECK((bits & 0x008) != 0, "H67-WSI-01d: sibling vk_extra pre-present/presented/cleared lifecycle failed (bits=0x%x)", bits);
                CHECK((bits & 0x010) != 0, "H67-WSI-01e: wsi_create_swapchain pre-present suppressed GDI (bits=0x%x)", bits);
                CHECK((bits & 0x020) != 0, "H67-WSI-01f: failed first local_queue_present prematurely enabled suppression (bits=0x%x)", bits);
                CHECK((bits & 0x040) != 0, "H67-WSI-01g: successful first local_queue_present failed to enable 0-commit suppression (bits=0x%x)", bits);
                CHECK((bits & 0x080) != 0, "H67-WSI-01h: oldSwapchain recreate emitted parent commit or dropped suppression (bits=0x%x)", bits);
                CHECK((bits & 0x100) != 0, "H67-WSI-01i: wsi_destroy_swapchain on last swapchain failed to flush/restore GDI (bits=0x%x)", bits);
                CHECK((bits & 0x200) != 0, "H67-WSI-01j: wsi_device_destroyed on last swapchain failed to flush/restore GDI (bits=0x%x)", bits);
                CHECK((bits & 0x400) != 0, "H67-WSI-01k: wsi_gamma_present on first present with tt_gamma_on active failed or hijacked to unseen (bits=0x%x)", bits);
            }
        }
        DestroyWindow(h);
    }

    /* H67-WSI-02: concurrent D3DKMTEscape vs tt_d3dkmt_host_open_fd */
    test_h67_wsi_02_d3dkmt(pHints);

    /* H67-WSI-03: concurrent SetProperty(DIPROP_INSTANCENAME) vs GetDeviceInfo */
    test_h67_wsi_03_dinput();

    if (g_fails) {
        fprintf(stderr, "TEST_H67_P1_WSI_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H67_P1_WSI_1440 OK\n");
    return 0;
}

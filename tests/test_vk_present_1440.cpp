/*
 * Regression tests for B11-VULKAN-PRESENT:
 *   pre4      D3D12 in-flight FIFO present when minimized or destroyed on a compositor without
 *             wp_fifo_v1 (Weston + tests/no_fifo.so) must not hang.
 *   p2w3_12   D3D12 FLIP_DISCARD swapchain in an empty (0x0) window (created 0x0 and resized 0x0)
 *             and in a WS_CHILD window of a minimized parent: S_OK and paced at one refresh
 *             (never DXGI_STATUS_OCCLUDED 087A0001 busy spin).
 *   p2w3_11   D3D11 FLIP_DISCARD and DISCARD (blt) in an empty (0x0) window and child of a
 *             minimized parent (Windows 11 26100 RUN25 HG: FLIP_DISCARD 0x0 -> S_OK paced;
 *             DISCARD 0x0 -> DXGI_STATUS_OCCLUDED at once).
 *   v32_7     Vulkan vkBeginCommandBuffer of a primary command buffer with uninitialized
 *             pInheritanceInfo (unmapped pointer and readable struct with unmapped pNext)
 *             must succeed; secondary command buffer with valid pInheritanceInfo succeeds;
 *             i386 unreadable pBeginInfo / pCreateInfo still fails with VK_ERROR_OUT_OF_HOST_MEMORY;
 *             vkCreateFence + vkDestroyFence fast path (pNext == NULL) and slow path (pNext != NULL).
 */
#define VK_USE_PLATFORM_WIN32_KHR
#define VK_NO_PROTOTYPES
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <initguid.h>
#include <d3d11.h>
#include <d3d12.h>
#include <dxgi1_4.h>
#include <dwmapi.h>
#include <vulkan/vulkan.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define NEED(e) do { HRESULT hr_ = (e); if (hr_ != S_OK) { printf("FAIL line %d: %s = %#lx\n", __LINE__, #e, (unsigned long)hr_); return 1; } } while (0)

static LRESULT CALLBACK wnd_proc(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcW(h, m, w, l); }
static void pump(void) { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); }
static double now_ms(void) { LARGE_INTEGER f, t; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&t); return t.QuadPart * 1000.0 / f.QuadPart; }
static double cpu_ms(void)
{
    FILETIME c, e, k, u;
    GetProcessTimes(GetCurrentProcess(), &c, &e, &k, &u);
    return ((((ULONGLONG)k.dwHighDateTime << 32) + k.dwLowDateTime) + (((ULONGLONG)u.dwHighDateTime << 32) + u.dwLowDateTime)) / 10000.0;
}
static double refresh_ms(void)
{
    HDC dc = GetDC(NULL);
    int hz = GetDeviceCaps(dc, VREFRESH);
    ReleaseDC(NULL, dc);
    return 1000.0 / (hz > 1 ? hz : 60);
}
static double run_presents(IDXGISwapChain1 *sc, const char *what, int n, UINT sync, UINT flags, HRESULT want)
{
    int other = 0; HRESULT last = want;
    double t0 = now_ms(), c0 = cpu_ms();
    for (int i = 0; i < n; i++) {
        HRESULT hr = sc->Present(sync, flags);
        if (hr != want) { other++; last = hr; }
        pump();
    }
    double t = now_ms() - t0, c = cpu_ms() - c0;
    printf("%s: %d calls %.1f ms, cpu %.0f ms, %d other (%#lx)\n", what, n, t, c, other, (unsigned long)last);
    CHECK(!other);
    return t;
}

static int make_d3d(bool d12, IDXGIFactory2 **fac_out, IUnknown **dev_out)
{
    HMODULE hdxgi = LoadLibraryW(L"dxgi.dll");
    auto pCreateDXGIFactory1 = hdxgi ? (HRESULT (WINAPI *)(REFIID, void **))(void *)GetProcAddress(hdxgi, "CreateDXGIFactory1") : NULL;
    IDXGIFactory2 *fac = NULL; IDXGIAdapter1 *ad = NULL; IUnknown *on = NULL;
    HRESULT hr = pCreateDXGIFactory1 ? pCreateDXGIFactory1(__uuidof(IDXGIFactory2), (void **)&fac) : E_FAIL;
    if (hr == S_OK) hr = fac->EnumAdapters1(0, &ad);
    if (hr == S_OK && d12) {
        HMODULE hd12 = LoadLibraryW(L"d3d12.dll");
        auto pD3D12CreateDevice = hd12 ? (HRESULT (WINAPI *)(IUnknown *, D3D_FEATURE_LEVEL, REFIID, void **))(void *)GetProcAddress(hd12, "D3D12CreateDevice") : NULL;
        ID3D12Device *dev = NULL;
        hr = pD3D12CreateDevice ? pD3D12CreateDevice(ad, D3D_FEATURE_LEVEL_11_0, __uuidof(ID3D12Device), (void **)&dev) : E_FAIL;
        D3D12_COMMAND_QUEUE_DESC qd = {};
        if (hr == S_OK) hr = dev->CreateCommandQueue(&qd, __uuidof(ID3D12CommandQueue), (void **)&on);
        if (dev) dev->Release();
    } else if (hr == S_OK) {
        HMODULE hd11 = LoadLibraryW(L"d3d11.dll");
        auto pD3D11CreateDevice = hd11 ? (HRESULT (WINAPI *)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT, const D3D_FEATURE_LEVEL *, UINT, UINT, ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **))(void *)GetProcAddress(hd11, "D3D11CreateDevice") : NULL;
        hr = pD3D11CreateDevice ? pD3D11CreateDevice(ad, D3D_DRIVER_TYPE_UNKNOWN, NULL, 0, NULL, 0, D3D11_SDK_VERSION, (ID3D11Device **)&on, NULL, NULL) : E_FAIL;
    }
    if (ad) ad->Release();
    if (hr != S_OK) {
        if (fac) fac->Release();
        printf("VK PRESENT 1440 SKIP: no Direct3D device (%#lx)\n", (unsigned long)hr);
        return -1;
    }
    *fac_out = fac;
    *dev_out = on;
    return 0;
}

/* PRE-4: D3D12 in-flight FIFO present when minimized or destroyed on compositor without wp_fifo_v1 */
static int test_pre4(void)
{
    WNDCLASSW wc = {}; wc.lpfnWndProc = wnd_proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"vkpre4";
    RegisterClassW(&wc);
    IDXGIFactory2 *fac = NULL; IUnknown *q = NULL;
    if (make_d3d(true, &fac, &q) < 0) return 0;

    const double ref = refresh_ms();

    /* Case 1: minimize while D3D12 presents are in flight (no sleep / drain before ShowWindow) */
    HWND w1 = CreateWindowExW(0, L"vkpre4", L"pre4-min", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 40, 40, 660, 400, NULL, NULL, wc.hInstance, NULL);
    pump();
    DXGI_SWAP_CHAIN_DESC1 sd = {};
    sd.Width = 640; sd.Height = 360; sd.Format = DXGI_FORMAT_B8G8R8A8_UNORM; sd.SampleDesc.Count = 1;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT; sd.BufferCount = 2; sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
    IDXGISwapChain1 *sc1 = NULL;
    NEED(fac->CreateSwapChainForHwnd(q, w1, &sd, NULL, NULL, &sc1));
    run_presents(sc1, "pre4-min shown", 5, 1, 0, S_OK);
    ShowWindow(w1, SW_MINIMIZE);
    CHECK(IsIconic(w1));
    const int n = 15;
    double c0 = cpu_ms();
    double t = run_presents(sc1, "pre4-min minimized", n, 1, 0, S_OK);
    double c = cpu_ms() - c0;
    CHECK(t >= ref * (n - 4) * 0.85);
    CHECK(c < t);
    double td0 = now_ms();
    DestroyWindow(w1);
    sc1->Release();
    double td = now_ms() - td0;
    printf("pre4-min destroy+release: %.1f ms\n", td);
    CHECK(td < 1500.0);

    /* Case 2: DestroyWindow while D3D12 presents are in flight (no sleep / drain) */
    HWND w2 = CreateWindowExW(0, L"vkpre4", L"pre4-destroy", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 60, 60, 660, 400, NULL, NULL, wc.hInstance, NULL);
    pump();
    IDXGISwapChain1 *sc2 = NULL;
    NEED(fac->CreateSwapChainForHwnd(q, w2, &sd, NULL, NULL, &sc2));
    run_presents(sc2, "pre4-destroy shown", 5, 1, 0, S_OK);
    double td2_0 = now_ms();
    DestroyWindow(w2);
    sc2->Release();
    double td2 = now_ms() - td2_0;
    printf("pre4-destroy destroy+release: %.1f ms\n", td2);
    CHECK(td2 < 1500.0);

    q->Release(); fac->Release();
    return 0;
}

/* P2W-3: D3D12 or D3D11 in 0x0 window and child of minimized parent */
static int test_p2w3(bool d12, bool blt)
{
    WNDCLASSW wc = {}; wc.lpfnWndProc = wnd_proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"vkp2w3";
    RegisterClassW(&wc);
    IDXGIFactory2 *fac = NULL; IUnknown *on = NULL;
    if (make_d3d(d12, &fac, &on) < 0) return 0;

    const double ref = refresh_ms();
    const int n = 15;
    const HRESULT want_0x0 = blt ? DXGI_STATUS_OCCLUDED : S_OK;

    /* Case A: 0x0 client window created empty, explicit 640x360 swapchain */
    HWND w0 = CreateWindowExW(0, L"vkp2w3", L"empty", WS_POPUP | WS_VISIBLE, 50, 50, 0, 0, NULL, NULL, wc.hInstance, NULL);
    pump();
    RECT rc = {}; GetClientRect(w0, &rc);
    CHECK(rc.right == rc.left && rc.bottom == rc.top);

    DXGI_SWAP_CHAIN_DESC1 sd = {};
    sd.Width = 640; sd.Height = 360; sd.Format = DXGI_FORMAT_B8G8R8A8_UNORM; sd.SampleDesc.Count = 1;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT; sd.BufferCount = 2;
    sd.SwapEffect = blt ? DXGI_SWAP_EFFECT_DISCARD : DXGI_SWAP_EFFECT_FLIP_DISCARD;
    IDXGISwapChain1 *sc0 = NULL;
    NEED(fac->CreateSwapChainForHwnd(on, w0, &sd, NULL, NULL, &sc0));
    double c0 = cpu_ms();
    double t0 = run_presents(sc0, blt ? "0x0 blt" : (d12 ? "0x0 d12" : "0x0 d11-flip"), n, 1, 0, want_0x0);
    double c = cpu_ms() - c0;
    if (blt) CHECK(t0 < ref * n / 2.0);
    else {
        CHECK(t0 >= ref * (n - 4) * 0.85);
        CHECK(c < t0);
        DXGI_SWAP_CHAIN_DESC1 d = {};
        NEED(sc0->GetDesc1(&d));
        printf("0x0 desc: %ux%u\n", d.Width, d.Height);
        CHECK(d.Width == 640 && d.Height == 360);
    }
    CHECK(run_presents(sc0, "0x0 TEST", 10, 1, DXGI_PRESENT_TEST, want_0x0) < ref * 8.0);
    sc0->Release();
    DestroyWindow(w0);

    /* Case B: visible 640x360 window resized to 0x0 after presenting */
    HWND wr = CreateWindowExW(0, L"vkp2w3", L"resize0", WS_POPUP | WS_VISIBLE, 50, 50, 640, 360, NULL, NULL, wc.hInstance, NULL);
    pump();
    sd.Width = 640; sd.Height = 360;
    IDXGISwapChain1 *scr = NULL;
    NEED(fac->CreateSwapChainForHwnd(on, wr, &sd, NULL, NULL, &scr));
    run_presents(scr, "resize0 shown", 3, 1, 0, S_OK);
    SetWindowPos(wr, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
    pump();
    GetClientRect(wr, &rc);
    CHECK(rc.right == rc.left && rc.bottom == rc.top);
    c0 = cpu_ms();
    double tr = run_presents(scr, blt ? "resized-0x0 blt" : (d12 ? "resized-0x0 d12" : "resized-0x0 d11-flip"), n, 1, 0, want_0x0);
    c = cpu_ms() - c0;
    if (blt) CHECK(tr < ref * n / 2.0);
    else {
        CHECK(tr >= ref * (n - 4) * 0.85);
        CHECK(c < tr);
    }
    scr->Release();
    DestroyWindow(wr);

    /* Case C: WS_CHILD window inside a minimized top-level parent */
    HWND parent = CreateWindowExW(0, L"vkp2w3", L"parent", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 50, 50, 660, 400, NULL, NULL, wc.hInstance, NULL);
    HWND child = CreateWindowExW(0, L"vkp2w3", L"child", WS_CHILD | WS_VISIBLE, 10, 10, 320, 240, parent, NULL, wc.hInstance, NULL);
    pump();
    sd.Width = 320; sd.Height = 240;
    IDXGISwapChain1 *scc = NULL;
    NEED(fac->CreateSwapChainForHwnd(on, child, &sd, NULL, NULL, &scc));
    run_presents(scc, "child shown", 3, 1, 0, S_OK);
    ShowWindow(parent, SW_MINIMIZE);
    pump();
    CHECK(IsIconic(parent) && !IsIconic(child));
    if (!blt) {
        c0 = cpu_ms();
        double tc = run_presents(scc, d12 ? "child-min-parent d12" : "child-min-parent d11-flip", n, 1, 0, S_OK);
        c = cpu_ms() - c0;
        CHECK(tc >= ref * (n - 4) * 0.85);
        CHECK(c < tc);
    }
    scc->Release();
    DestroyWindow(parent);

    on->Release(); fac->Release();
    return 0;
}

/* V32-7 & 6d: Vulkan 32-bit vkBeginCommandBuffer pInheritanceInfo + vkCreateFence fast/slow paths */
static int test_v32_7(void)
{
    HMODULE m = LoadLibraryA("winevulkan.dll");
    if (!m) m = LoadLibraryA("vulkan-1.dll");
    if (!m) { printf("VK PRESENT 1440 SKIP: no vulkan dll\n"); return 0; }
    auto gipa = (PFN_vkGetInstanceProcAddr)(void *)GetProcAddress(m, "vkGetInstanceProcAddr");
    CHECK(gipa != NULL);
    if (!gipa) return 1;

    auto vkCreateInstance = (PFN_vkCreateInstance)gipa(NULL, "vkCreateInstance");
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "test_vk_present_1440", 1, "test", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 0, NULL };
    VkInstance inst = VK_NULL_HANDLE;
    VkResult vr = vkCreateInstance(&ici, NULL, &inst);
    if (vr != VK_SUCCESS || !inst) { printf("VK PRESENT 1440 SKIP: vkCreateInstance=%d\n", vr); return 0; }

    auto vkDestroyInstance = (PFN_vkDestroyInstance)gipa(inst, "vkDestroyInstance");
    auto vkEnumeratePhysicalDevices = (PFN_vkEnumeratePhysicalDevices)gipa(inst, "vkEnumeratePhysicalDevices");
    auto vkCreateDevice = (PFN_vkCreateDevice)gipa(inst, "vkCreateDevice");
    auto vkGetDeviceProcAddr = (PFN_vkGetDeviceProcAddr)gipa(inst, "vkGetDeviceProcAddr");

    uint32_t npd = 0;
    vkEnumeratePhysicalDevices(inst, &npd, NULL);
    if (!npd) { vkDestroyInstance(inst, NULL); printf("VK PRESENT 1440 SKIP: no physical devices\n"); return 0; }
    VkPhysicalDevice pd = VK_NULL_HANDLE;
    npd = 1;
    vr = vkEnumeratePhysicalDevices(inst, &npd, &pd);
    CHECK((vr == VK_SUCCESS || vr == VK_INCOMPLETE) && pd != VK_NULL_HANDLE);

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 0, NULL, NULL };
    VkDevice dev = VK_NULL_HANDLE;
    vr = vkCreateDevice(pd, &dci, NULL, &dev);
    CHECK(vr == VK_SUCCESS && dev != VK_NULL_HANDLE);
    if (vr != VK_SUCCESS) { vkDestroyInstance(inst, NULL); return 1; }

#define DFN(f) auto f = (PFN_##f)vkGetDeviceProcAddr(dev, #f); CHECK(f != NULL)
    DFN(vkDestroyDevice);
    DFN(vkCreateCommandPool);
    DFN(vkDestroyCommandPool);
    DFN(vkAllocateCommandBuffers);
    DFN(vkFreeCommandBuffers);
    DFN(vkBeginCommandBuffer);
    DFN(vkEndCommandBuffer);
    DFN(vkResetCommandBuffer);
    DFN(vkCreateFence);
    DFN(vkDestroyFence);
    DFN(vkGetFenceStatus);
#undef DFN

    VkCommandPoolCreateInfo cpci = { VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, NULL, VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT, 0 };
    VkCommandPool pool = VK_NULL_HANDLE;
    CHECK(vkCreateCommandPool(dev, &cpci, NULL, &pool) == VK_SUCCESS);

    VkCommandBuffer primary = VK_NULL_HANDLE, secondary = VK_NULL_HANDLE;
    VkCommandBufferAllocateInfo cbai = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, NULL, pool, VK_COMMAND_BUFFER_LEVEL_PRIMARY, 1 };
    CHECK(vkAllocateCommandBuffers(dev, &cbai, &primary) == VK_SUCCESS);
    cbai.level = VK_COMMAND_BUFFER_LEVEL_SECONDARY;
    CHECK(vkAllocateCommandBuffers(dev, &cbai, &secondary) == VK_SUCCESS);

    /* V32-7 A: primary command buffer with unmapped garbage pInheritanceInfo (spec: ignored) */
    VkCommandBufferBeginInfo bi = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO, NULL, 0, (const VkCommandBufferInheritanceInfo *)(uintptr_t)0xDEADBEEFu };
    vr = vkBeginCommandBuffer(primary, &bi);
    printf("primary garbage pInheritanceInfo: %d\n", (int)vr);
    CHECK(vr == VK_SUCCESS);
    if (vr == VK_SUCCESS) CHECK(vkEndCommandBuffer(primary) == VK_SUCCESS);

    /* V32-7 B: primary command buffer with readable-garbage pInheritanceInfo (including PAGE_GUARD to prove unread) */
    VkCommandBufferInheritanceInfo bad_inh = {};
    bad_inh.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_INHERITANCE_INFO;
    bad_inh.pNext = (const void *)(uintptr_t)0xDEADCAFEu;
    bi.pInheritanceInfo = &bad_inh;
    vr = vkBeginCommandBuffer(primary, &bi);
    printf("primary garbage pInheritanceInfo->pNext: %d\n", (int)vr);
    CHECK(vr == VK_SUCCESS);
    if (vr == VK_SUCCESS) CHECK(vkEndCommandBuffer(primary) == VK_SUCCESS);

    void *guard_pg = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(guard_pg != NULL);
    if (guard_pg) {
        memset(guard_pg, 0xA5, 4096);
        DWORD oldp = 0;
        CHECK(VirtualProtect(guard_pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
        bi.pInheritanceInfo = (const VkCommandBufferInheritanceInfo *)guard_pg;
        vr = vkBeginCommandBuffer(primary, &bi);
        MEMORY_BASIC_INFORMATION mbi = {};
        CHECK(VirtualQuery(guard_pg, &mbi, sizeof mbi) == sizeof mbi);
        printf("primary PAGE_GUARD pInheritanceInfo: %d protect=%#lx\n", (int)vr, (unsigned long)mbi.Protect);
        CHECK(vr == VK_SUCCESS);
        CHECK((mbi.Protect & PAGE_GUARD) != 0);   /* proves primary pInheritanceInfo was not read */
        if (vr == VK_SUCCESS) CHECK(vkEndCommandBuffer(primary) == VK_SUCCESS);
        VirtualFree(guard_pg, 0, MEM_RELEASE);
    }

    /* V32-7 C: secondary command buffer with valid pInheritanceInfo */
    VkCommandBufferInheritanceInfo good_inh = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_INHERITANCE_INFO, NULL, VK_NULL_HANDLE, 0, VK_NULL_HANDLE, VK_FALSE, 0, 0 };
    bi.pInheritanceInfo = &good_inh;
    vr = vkBeginCommandBuffer(secondary, &bi);
    printf("secondary valid pInheritanceInfo: %d\n", (int)vr);
    CHECK(vr == VK_SUCCESS);
    if (vr == VK_SUCCESS) CHECK(vkEndCommandBuffer(secondary) == VK_SUCCESS);

#ifndef _WIN64
    /* V32-7 D (i386): secondary CB with bad pInheritanceInfo or bad pInheritanceInfo->pNext MUST fail OOM (never pass NULL) */
    bi.pInheritanceInfo = (const VkCommandBufferInheritanceInfo *)(uintptr_t)0xDEADBEEFu;
    vr = vkBeginCommandBuffer(secondary, &bi);
    printf("i386 secondary bad pInheritanceInfo: %d\n", (int)vr);
    CHECK(vr == VK_ERROR_OUT_OF_HOST_MEMORY);
    bi.pInheritanceInfo = &bad_inh;
    vr = vkBeginCommandBuffer(secondary, &bi);
    printf("i386 secondary bad pInheritanceInfo->pNext: %d\n", (int)vr);
    CHECK(vr == VK_ERROR_OUT_OF_HOST_MEMORY);

    /* V32-7 E (i386): CB free + reuse ABA (freed secondary handle reused as primary must ignore bad pInheritanceInfo) */
    vkFreeCommandBuffers(dev, pool, 1, &secondary);
    secondary = VK_NULL_HANDLE;
    VkCommandBuffer reused[8] = {};
    cbai.commandPool = pool;
    cbai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
    cbai.commandBufferCount = 8;
    CHECK(vkAllocateCommandBuffers(dev, &cbai, reused) == VK_SUCCESS);
    bi.pInheritanceInfo = (const VkCommandBufferInheritanceInfo *)(uintptr_t)0xDEADBEEFu;
    for (int i = 0; i < 8; i++) {
        CHECK(vkBeginCommandBuffer(reused[i], &bi) == VK_SUCCESS);
        CHECK(vkEndCommandBuffer(reused[i]) == VK_SUCCESS);
    }
    vkFreeCommandBuffers(dev, pool, 8, reused);

    /* Also test vkDestroyCommandPool forgetting secondary CBs before pool/handle reuse */
    VkCommandPool sec_pool = VK_NULL_HANDLE;
    CHECK(vkCreateCommandPool(dev, &cpci, NULL, &sec_pool) == VK_SUCCESS);
    VkCommandBuffer sec2 = VK_NULL_HANDLE;
    cbai.commandPool = sec_pool; cbai.level = VK_COMMAND_BUFFER_LEVEL_SECONDARY; cbai.commandBufferCount = 1;
    CHECK(vkAllocateCommandBuffers(dev, &cbai, &sec2) == VK_SUCCESS);
    CHECK(vkBeginCommandBuffer(sec2, &bi) == VK_ERROR_OUT_OF_HOST_MEMORY);
    vkDestroyCommandPool(dev, sec_pool, NULL);
    VkCommandPool pri_pool = VK_NULL_HANDLE;
    CHECK(vkCreateCommandPool(dev, &cpci, NULL, &pri_pool) == VK_SUCCESS);
    VkCommandBuffer pri2[4] = {};
    cbai.commandPool = pri_pool; cbai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY; cbai.commandBufferCount = 4;
    CHECK(vkAllocateCommandBuffers(dev, &cbai, pri2) == VK_SUCCESS);
    for (int i = 0; i < 4; i++) {
        CHECK(vkBeginCommandBuffer(pri2[i], &bi) == VK_SUCCESS);
        CHECK(vkEndCommandBuffer(pri2[i]) == VK_SUCCESS);
    }
    vkDestroyCommandPool(dev, pri_pool, NULL);

    /* V32-7 F (i386): unreadable pBeginInfo itself MUST still fail with VK_ERROR_OUT_OF_HOST_MEMORY */
    vr = vkBeginCommandBuffer(primary, (const VkCommandBufferBeginInfo *)(uintptr_t)0xDEADBEEFu);
    printf("i386 bad pBeginInfo: %d\n", (int)vr);
    CHECK(vr == VK_ERROR_OUT_OF_HOST_MEMORY);

    /* 6d (i386): unreadable pCreateInfo and page-straddling unmapped VkFenceCreateInfo MUST fail OOM (never SIGSEGV) */
    VkFence bad_f = VK_NULL_HANDLE;
    vr = vkCreateFence(dev, (const VkFenceCreateInfo *)(uintptr_t)0xDEADBEEFu, NULL, &bad_f);
    printf("i386 bad fence pCreateInfo: %d\n", (int)vr);
    CHECK(vr == VK_ERROR_OUT_OF_HOST_MEMORY);

    char *two = (char *)VirtualAlloc(NULL, 8192, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(two != NULL);
    if (two) {
        /* Straddle end: sType (+0) and pNext=NULL (+4) mapped in page 0, flags (+8) unmapped in page 1 */
        CHECK(VirtualAlloc(two, 4096, MEM_COMMIT, PAGE_READWRITE) == two);
        VkFenceCreateInfo *end_ci = (VkFenceCreateInfo *)(two + 4096 - 8);
        end_ci->sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
        end_ci->pNext = NULL;
        vr = vkCreateFence(dev, end_ci, NULL, &bad_f);
        printf("i386 fence straddle-end: %d\n", (int)vr);
        CHECK(vr == VK_ERROR_OUT_OF_HOST_MEMORY);
        VirtualFree(two, 0, MEM_RELEASE);
    }
    two = (char *)VirtualAlloc(NULL, 8192, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(two != NULL);
    if (two) {
        /* Straddle start: sType (+0) unmapped in page 0, pNext=NULL (+4) and flags (+8) mapped in page 1 */
        CHECK(VirtualAlloc(two + 4096, 4096, MEM_COMMIT, PAGE_READWRITE) == two + 4096);
        VkFenceCreateInfo *start_ci = (VkFenceCreateInfo *)(two + 4096 - 4);
        *(void **)(two + 4096) = NULL;
        *(VkFenceCreateFlags *)(two + 4096 + 4) = 0;
        vr = vkCreateFence(dev, start_ci, NULL, &bad_f);
        printf("i386 fence straddle-start: %d\n", (int)vr);
        CHECK(vr == VK_ERROR_OUT_OF_HOST_MEMORY);
        VirtualFree(two, 0, MEM_RELEASE);
    }
#endif

    /* 6d: vkCreateFence fast path (pNext == NULL) + slow path (pNext != NULL) */
    VkFence f1 = VK_NULL_HANDLE, f2 = VK_NULL_HANDLE, f3 = VK_NULL_HANDLE;
    VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, VK_FENCE_CREATE_SIGNALED_BIT };
    CHECK(vkCreateFence(dev, &fci, NULL, &f1) == VK_SUCCESS && f1 != VK_NULL_HANDLE);
    CHECK(vkGetFenceStatus(dev, f1) == VK_SUCCESS);
    fci.flags = 0;
    CHECK(vkCreateFence(dev, &fci, NULL, &f2) == VK_SUCCESS && f2 != VK_NULL_HANDLE);
    CHECK(vkGetFenceStatus(dev, f2) == VK_NOT_READY);

    VkExportFenceCreateInfo efci = { VK_STRUCTURE_TYPE_EXPORT_FENCE_CREATE_INFO, NULL, 0 };
    fci.pNext = &efci;
    fci.flags = VK_FENCE_CREATE_SIGNALED_BIT;
    CHECK(vkCreateFence(dev, &fci, NULL, &f3) == VK_SUCCESS && f3 != VK_NULL_HANDLE);
    CHECK(vkGetFenceStatus(dev, f3) == VK_SUCCESS);
    vkDestroyFence(dev, f1, NULL);
    vkDestroyFence(dev, f2, NULL);
    vkDestroyFence(dev, f3, NULL);

    /* 6d: quick create/destroy loop sanity */
    fci.pNext = NULL; fci.flags = 0;
    double t0 = now_ms();
    for (int i = 0; i < 2000; i++) {
        VkFence f = VK_NULL_HANDLE;
        if (vkCreateFence(dev, &fci, NULL, &f) != VK_SUCCESS || !f) { CHECK(!"fence churn"); break; }
        vkDestroyFence(dev, f, NULL);
    }
    printf("fence create+destroy 2000x: %.1f ms (%.0f ns/op)\n", now_ms() - t0, (now_ms() - t0) * 1e6 / 2000.0);

    vkDestroyCommandPool(dev, pool, NULL);
    vkDestroyDevice(dev, NULL);
    vkDestroyInstance(inst, NULL);
    return 0;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *mode = argc > 1 ? argv[1] : "v32_7";
    int rc = 0;
    if (!strcmp(mode, "pre4")) rc = test_pre4();
    else if (!strcmp(mode, "p2w3_12")) rc = test_p2w3(true, false);
    else if (!strcmp(mode, "p2w3_11")) rc = test_p2w3(false, false);
    else if (!strcmp(mode, "p2w3_11_blt")) rc = test_p2w3(false, true);
    else if (!strcmp(mode, "v32_7")) rc = test_v32_7();
    else { printf("unknown mode: %s\n", mode); return 2; }
    if (rc) return rc;
    printf(fails ? "VK PRESENT 1440 FAIL (%d)\n" : "VK PRESENT 1440 OK\n", fails);
    return fails != 0;
}

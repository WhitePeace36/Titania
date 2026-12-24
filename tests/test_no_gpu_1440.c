/* ENV-1: a computer without a usable Vulkan driver. Every way into Direct3D and Vulkan answers with an error or with no
 * adapters, also the second time, and the program goes on. tests/run_tests.sh takes the driver away in several ways:
 *   (nothing)   VK_DRIVER_FILES names no file, or there is no Vulkan loader library: one line on stderr names the driver
 *   nodevice    the driver is there, but vkCreateDevice fails (tests/env_gpu_icd.c)
 *   noenum      the driver is there, but vkEnumeratePhysicalDevices fails
 *   one yes|no  only Direct3DCreate9, once: an object, or NULL */
#define COBJMACROS
#define INITGUID
#define VK_NO_PROTOTYPES
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <d3d9.h>
#include <d3d10.h>
#include <d3d11.h>
#include <d3d12.h>
#include <ddraw.h>
#include <dxgi1_6.h>
#include <vulkan/vulkan_core.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

static void *fn(const char *dll, const char *name)
{
    HMODULE m = LoadLibraryA(dll);
    void *p = m ? (void *)(uintptr_t)GetProcAddress(m, name) : NULL;
    if (!p) { printf("FAIL %s!%s is not there\n", dll, name); fails++; }
    return p;
}

int main(int argc, char **argv)
{
    int adapters = argc > 1 && !strcmp(argv[1], "nodevice");   /* there are some, but no device can be made */
    int driver = argc > 1;
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 2 && !strcmp(argv[1], "one")) {
        IDirect3D9 *(WINAPI *create)(UINT) = fn("d3d9.dll", "Direct3DCreate9");
        IDirect3D9 *o = create ? create(D3D_SDK_VERSION) : NULL;
        printf("Direct3DCreate9: %s\n", o ? "an object" : "NULL");
        CHECK((o != NULL) == !strcmp(argv[2], "yes"));
        if (o) IDirect3D9_Release(o);
        return fails != 0;
    }

    /* a program's own Vulkan calls keep the loader's error */
    PFN_vkGetInstanceProcAddr gipa = (PFN_vkGetInstanceProcAddr)fn("vulkan-1.dll", "vkGetInstanceProcAddr");
    PFN_vkCreateInstance ci = (PFN_vkCreateInstance)fn("vulkan-1.dll", "vkCreateInstance");
    if (!gipa || !ci) return 1;
    for (int i = 0; i < 2; i++) {
        VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "no_gpu", 1, NULL, 0, VK_API_VERSION_1_1 };
        VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &app, 0, NULL, 0, NULL };
        VkInstance inst = VK_NULL_HANDLE;
        VkResult r = ci(&ici, NULL, &inst);
        printf("vkCreateInstance: %d\n", r);
        if (driver && r) { printf("NO_GPU SKIP: no lavapipe\n"); return 0; }
        CHECK(driver ? r == VK_SUCCESS : r == VK_ERROR_INCOMPATIBLE_DRIVER || r == VK_ERROR_INITIALIZATION_FAILED);
        if (r) continue;
        PFN_vkEnumeratePhysicalDevices epd = (PFN_vkEnumeratePhysicalDevices)gipa(inst, "vkEnumeratePhysicalDevices");
        uint32_t n = 77;
        CHECK(epd != NULL);
        if (epd) { r = epd(inst, &n, NULL); printf("vkEnumeratePhysicalDevices: %d, %u\n", r, n); CHECK(adapters ? !r && n : r < 0 || !n); }
        PFN_vkDestroyInstance di = (PFN_vkDestroyInstance)gipa(inst, "vkDestroyInstance");
        if (di) di(inst, NULL);
    }

    IDirect3D9 *(WINAPI *d9)(UINT) = fn("d3d9.dll", "Direct3DCreate9");
    HRESULT (WINAPI *d9ex)(UINT, IDirect3D9Ex **) = fn("d3d9.dll", "Direct3DCreate9Ex");
    void *(WINAPI *d8)(UINT) = fn("d3d8.dll", "Direct3DCreate8");
    for (int i = 0; i < 2 && d9 && d9ex && d8; i++) {
        IDirect3D9 *o = d9(D3D_SDK_VERSION);
        UINT n = o ? IDirect3D9_GetAdapterCount(o) : 0;
        printf("Direct3DCreate9: %s, %u adapters\n", o ? "an object" : "NULL", n);
        CHECK((o != NULL) == adapters);
        if (o) {
            IDirect3DDevice9 *dev = (void *)1;
            D3DPRESENT_PARAMETERS pp = { .BackBufferWidth = 64, .BackBufferHeight = 64, .BackBufferFormat = D3DFMT_X8R8G8B8, .BackBufferCount = 1,
                                         .SwapEffect = D3DSWAPEFFECT_DISCARD, .hDeviceWindow = GetDesktopWindow(), .Windowed = TRUE };
            CHECK(n);
            HRESULT h = IDirect3D9_CreateDevice(o, 0, D3DDEVTYPE_HAL, GetDesktopWindow(), D3DCREATE_HARDWARE_VERTEXPROCESSING, &pp, &dev);
            printf(" CreateDevice %08lx\n", h);
            CHECK(FAILED(h));
            IDirect3D9_Release(o);
        }
        IDirect3D9Ex *ox = NULL;
        HRESULT h = d9ex(D3D_SDK_VERSION, &ox);
        printf("Direct3DCreate9Ex: %08lx, %u adapters\n", h, ox ? IDirect3D9Ex_GetAdapterCount(ox) : 0);
        CHECK(adapters ? h == S_OK && ox : h == D3DERR_NOTAVAILABLE && !ox);
        if (ox) IDirect3D9Ex_Release(ox);
        IUnknown *o8 = d8(220);
        CHECK((o8 != NULL) == adapters);
        printf("Direct3DCreate8: %s\n", o8 ? "an object" : "NULL");
        if (o8) IUnknown_Release(o8);
    }

    HRESULT (WINAPI *f0)(REFIID, void **) = fn("dxgi.dll", "CreateDXGIFactory");
    HRESULT (WINAPI *f1)(REFIID, void **) = fn("dxgi.dll", "CreateDXGIFactory1");
    HRESULT (WINAPI *f2)(UINT, REFIID, void **) = fn("dxgi.dll", "CreateDXGIFactory2");
    for (int i = 0; i < 6 && f0 && f1 && f2; i++) {
        IDXGIFactory1 *f = (void *)1;
        HRESULT h = i % 3 == 0 ? f0(&IID_IDXGIFactory, (void **)&f) : i % 3 == 1 ? f1(&IID_IDXGIFactory1, (void **)&f) : f2(0, &IID_IDXGIFactory2, (void **)&f);
        printf("CreateDXGIFactory%d: %08lx", i % 3, h);
        CHECK(adapters ? h == S_OK && f : h == E_FAIL && !f);
        if (f) {
            IDXGIAdapter *a = NULL;
            h = IDXGIFactory_EnumAdapters(f, 0, &a);
            printf(", EnumAdapters(0) %08lx", h);
            CHECK(h == S_OK && a);
            if (a) IDXGIAdapter_Release(a);
            IDXGIFactory1_Release(f);
        }
        printf("\n");
    }

    PFN_D3D11_CREATE_DEVICE d11 = fn("d3d11.dll", "D3D11CreateDevice");
    HRESULT (WINAPI *d10)(IDXGIAdapter *, D3D10_DRIVER_TYPE, HMODULE, UINT, UINT, ID3D10Device **) = fn("d3d10.dll", "D3D10CreateDevice");
    PFN_D3D12_CREATE_DEVICE d12 = fn("d3d12.dll", "D3D12CreateDevice");
    for (int i = 0; i < 4 && d11 && d10 && d12; i++) {
        ID3D11Device *a = NULL; ID3D10Device *b = NULL; ID3D12Device *c = NULL;
        HRESULT h = d11(NULL, i & 1 ? D3D_DRIVER_TYPE_WARP : D3D_DRIVER_TYPE_HARDWARE, NULL, 0, NULL, 0, D3D11_SDK_VERSION, &a, NULL, NULL);
        HRESULT h10 = d10(NULL, i & 1 ? D3D10_DRIVER_TYPE_WARP : D3D10_DRIVER_TYPE_HARDWARE, NULL, 0, D3D10_SDK_VERSION, &b);
        HRESULT h12 = d12(NULL, D3D_FEATURE_LEVEL_11_0, &IID_ID3D12Device, (void **)&c);
        printf("D3D11CreateDevice(%s): %08lx, D3D10CreateDevice: %08lx, D3D12CreateDevice: %08lx\n", i & 1 ? "WARP" : "HARDWARE", h, h10, h12);
        CHECK(FAILED(h) && !a && FAILED(h10) && !b && FAILED(h12) && !c);
    }
    HRESULT (WINAPI *dd)(GUID *, void **, REFIID, IUnknown *) = fn("ddraw.dll", "DirectDrawCreateEx");
    for (int i = 0; i < 2 && dd; i++) {
        IDirectDraw7 *o = NULL;
        HRESULT h = dd(NULL, (void **)&o, &IID_IDirectDraw7, NULL);
        printf("DirectDrawCreateEx: %08lx\n", h);
        CHECK(SUCCEEDED(h) == (o != NULL));
        if (o) IDirectDraw7_Release(o);
    }
    printf(fails ? "NO_GPU FAILED: %d\n" : "NO_GPU OK\n", fails);
    return fails != 0;
}

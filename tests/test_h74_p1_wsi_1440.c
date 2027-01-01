/*
 * Focused dual-arch regression test for Bug Hunt 74 Domain-4 (WSI, Vulkan, OpenGL, Audio, Input, UI):
 *   - H74-WSI-01/04/05 + H74-AV-07 (vulkan.cpp): lazy optional std::deque locals across 8 VK entrypoints
 *     (vkCreateInstance debug pNext, vkGetPhysicalDeviceImageFormatProperties2, vkCreateImage, vkCreateBuffer,
 *      vkAllocateMemory, vkCreateSemaphore, vkCreateFence) + queue_devs / phys_dev_insts hash probes.
 *   - H74-WSI-02 (user32_rawinput.cpp): GetRawInputBuffer TryBuf path.
 *   - H74-WSI-03/10 + H74-AV-05 + H74-LIM-01 (dinput.cpp): WriteEffectToFile guarded vectors + EnumEffectsInFile
 *     round-trip, make_device + build_objects, FindDevice unbounded (>32768-char) & PAGE_NOACCESS probes,
 *     IDirectInputJoyConfig8::EnumTypes.
 *   - H74-WSI-06 (ddraw.cpp): surface_free_one guarded explicit_children / out_pals / out_unks teardown.
 *   - H74-WSI-07/08 (winmm_wave.cpp, winmm_midi.cpp): probed wave_out/wave_in/Stream/MidiIn opens.
 *   - H74-WSI-11 + H74-LIM-01 (dsound_capture.cpp, d3dcompiler.cpp): DirectSoundPrivate interface_path/narrow,
 *     D3DCompileFromFile, D3DReturnFailure1 unbounded (>256-char) & fault-safe file path.
 *   - H74-WSI-13/14 (xaudio2.cpp, opengl.cpp): open_device error trace, wglCreateContextAttribsARB stack
 *     egl_attrs + wglShareLists copy.
 *   - H74-AV-07 (wintab32.cpp, user32_rim_inject_ext.cpp): WTOpenW/WTClose, RIMRegisterForInput/RIMAddInputObserver.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define DIRECTINPUT_VERSION 0x0800
#include <windows.h>
#include <mmsystem.h>
#include <ddraw.h>
#include <dinput.h>
#include <dsound.h>
#include <GL/gl.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#define VK_NO_PROTOTYPES
#include <vulkan/vulkan.h>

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

/* ------------------------------------------------------------------ 1. Vulkan pNext lazy deques + hash probes */
static VKAPI_ATTR VkBool32 VKAPI_CALL dbg_cb(
    VkDebugUtilsMessageSeverityFlagBitsEXT s, VkDebugUtilsMessageTypeFlagsEXT t,
    const VkDebugUtilsMessengerCallbackDataEXT *d, void *u)
{
    (void)s; (void)t; (void)d; (void)u;
    return VK_FALSE;
}

typedef struct VkExportSemaphoreWin32HandleInfoKHR_t {
    VkStructureType sType;
    const void *pNext;
    const void *pAttributes;
    DWORD dwAccess;
    LPCWSTR name;
} VkExportSemaphoreWin32HandleInfoKHR_t;

typedef struct VkExportFenceWin32HandleInfoKHR_t {
    VkStructureType sType;
    const void *pNext;
    const void *pAttributes;
    DWORD dwAccess;
    LPCWSTR name;
} VkExportFenceWin32HandleInfoKHR_t;

static void test_vulkan_deques_and_maps(void)
{
    HMODULE vk = LoadLibraryA("vulkan-1.dll");
    if (!vk) return;
    PFN_vkGetInstanceProcAddr gipa = (PFN_vkGetInstanceProcAddr)(void *)GetProcAddress(vk, "vkGetInstanceProcAddr");
    CHECK(gipa != NULL, "vkGetInstanceProcAddr missing");
    if (!gipa) { FreeLibrary(vk); return; }
    PFN_vkCreateInstance pCreateInst = (PFN_vkCreateInstance)gipa(VK_NULL_HANDLE, "vkCreateInstance");
    CHECK(pCreateInst != NULL, "vkCreateInstance missing");
    if (!pCreateInst) { FreeLibrary(vk); return; }

    /* H74-WSI-01: vkCreateInstance with debug messenger pNext + without pNext */
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "h74", 1, "h74", 1, VK_API_VERSION_1_1 };
    VkDebugUtilsMessengerCreateInfoEXT du = {
        VK_STRUCTURE_TYPE_DEBUG_UTILS_MESSENGER_CREATE_INFO_EXT, NULL, 0,
        VK_DEBUG_UTILS_MESSAGE_SEVERITY_ERROR_BIT_EXT,
        VK_DEBUG_UTILS_MESSAGE_TYPE_GENERAL_BIT_EXT, dbg_cb, NULL
    };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, &du, 0, &ai, 0, NULL, 0, NULL };
    VkInstance inst = VK_NULL_HANDLE;
    VkResult r = pCreateInst(&ici, NULL, &inst);
    if (r != VK_SUCCESS) {
        ici.pNext = NULL;
        r = pCreateInst(&ici, NULL, &inst);
    }
    if (r != VK_SUCCESS || !inst) { FreeLibrary(vk); return; }

    PFN_vkDestroyInstance pDestroyInst = (PFN_vkDestroyInstance)gipa(inst, "vkDestroyInstance");
    PFN_vkEnumeratePhysicalDevices pEnumPd = (PFN_vkEnumeratePhysicalDevices)gipa(inst, "vkEnumeratePhysicalDevices");
    PFN_vkGetPhysicalDeviceImageFormatProperties2 pIfp2 =
        (PFN_vkGetPhysicalDeviceImageFormatProperties2)gipa(inst, "vkGetPhysicalDeviceImageFormatProperties2");
    PFN_vkCreateDevice pCreateDev = (PFN_vkCreateDevice)gipa(inst, "vkCreateDevice");
    PFN_vkGetDeviceProcAddr gdpa = (PFN_vkGetDeviceProcAddr)gipa(inst, "vkGetDeviceProcAddr");

    uint32_t npd = 0;
    if (pEnumPd && pEnumPd(inst, &npd, NULL) == VK_SUCCESS && npd > 0) {
        VkPhysicalDevice pds[4];
        if (npd > 4) npd = 4;
        if (pEnumPd(inst, &npd, pds) == VK_SUCCESS && npd > 0) {
            VkPhysicalDevice pd = pds[0];
            /* H74-WSI-01: ext_image_format_props2_impl with Win32 external handle type */
            if (pIfp2) {
                VkPhysicalDeviceExternalImageFormatInfo efi = {
                    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO, NULL,
                    VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
                };
                VkPhysicalDeviceImageFormatInfo2 ifi = {
                    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_FORMAT_INFO_2, &efi,
                    VK_FORMAT_R8G8B8A8_UNORM, VK_IMAGE_TYPE_2D, VK_IMAGE_TILING_OPTIMAL,
                    VK_IMAGE_USAGE_TRANSFER_SRC_BIT, 0
                };
                VkExternalImageFormatProperties efp = { VK_STRUCTURE_TYPE_EXTERNAL_IMAGE_FORMAT_PROPERTIES, NULL, {0,0,0} };
                VkImageFormatProperties2 ifp = { VK_STRUCTURE_TYPE_IMAGE_FORMAT_PROPERTIES_2, &efp, {{0,0,0},0,0,0,0} };
                VkResult ir = pIfp2(pd, &ifi, &ifp);
                CHECK(ir == VK_SUCCESS || ir == VK_ERROR_FORMAT_NOT_SUPPORTED,
                      "vkGetPhysicalDeviceImageFormatProperties2(WIN32) -> %d", (int)ir);
            }

            float prio = 1.0f;
            VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
            VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 0, NULL, NULL };
            VkDevice dev = VK_NULL_HANDLE;
            if (pCreateDev && pCreateDev(pd, &dci, NULL, &dev) == VK_SUCCESS && dev && gdpa) {
                PFN_vkDestroyDevice pDestroyDev = (PFN_vkDestroyDevice)gdpa(dev, "vkDestroyDevice");
                PFN_vkGetDeviceQueue pGetQ = (PFN_vkGetDeviceQueue)gdpa(dev, "vkGetDeviceQueue");
                PFN_vkGetDeviceQueue2 pGetQ2 = (PFN_vkGetDeviceQueue2)gdpa(dev, "vkGetDeviceQueue2");
                PFN_vkCreateImage pCreateImg = (PFN_vkCreateImage)gdpa(dev, "vkCreateImage");
                PFN_vkDestroyImage pDestroyImg = (PFN_vkDestroyImage)gdpa(dev, "vkDestroyImage");
                PFN_vkCreateBuffer pCreateBuf = (PFN_vkCreateBuffer)gdpa(dev, "vkCreateBuffer");
                PFN_vkDestroyBuffer pDestroyBuf = (PFN_vkDestroyBuffer)gdpa(dev, "vkDestroyBuffer");
                PFN_vkCreateSemaphore pCreateSem = (PFN_vkCreateSemaphore)gdpa(dev, "vkCreateSemaphore");
                PFN_vkDestroySemaphore pDestroySem = (PFN_vkDestroySemaphore)gdpa(dev, "vkDestroySemaphore");
                PFN_vkCreateFence pCreateFence = (PFN_vkCreateFence)gdpa(dev, "vkCreateFence");
                PFN_vkDestroyFence pDestroyFence = (PFN_vkDestroyFence)gdpa(dev, "vkDestroyFence");

                /* H74-WSI-04: queue_devs() guarded map insert */
                VkQueue q1 = VK_NULL_HANDLE, q2 = VK_NULL_HANDLE;
                if (pGetQ) pGetQ(dev, 0, 0, &q1);
                if (pGetQ2) {
                    VkDeviceQueueInfo2 qi2 = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_INFO_2, NULL, 0, 0, 0 };
                    pGetQ2(dev, &qi2, &q2);
                }
                CHECK(q1 != VK_NULL_HANDLE, "vkGetDeviceQueue returned NULL");

                /* H74-WSI-01: vkCreateImage / vkCreateBuffer / vkCreateSemaphore / vkCreateFence with Win32 pNext */
                if (pCreateImg && pDestroyImg) {
                    VkExternalMemoryImageCreateInfo emi = {
                        VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO, NULL,
                        VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
                    };
                    VkImageCreateInfo imci = {
                        VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO, &emi, 0, VK_IMAGE_TYPE_2D,
                        VK_FORMAT_R8G8B8A8_UNORM, { 16, 16, 1 }, 1, 1, VK_SAMPLE_COUNT_1_BIT,
                        VK_IMAGE_TILING_OPTIMAL, VK_IMAGE_USAGE_TRANSFER_SRC_BIT,
                        VK_SHARING_MODE_EXCLUSIVE, 0, NULL, VK_IMAGE_LAYOUT_UNDEFINED
                    };
                    VkImage img = VK_NULL_HANDLE;
                    if (pCreateImg(dev, &imci, NULL, &img) == VK_SUCCESS && img) pDestroyImg(dev, img, NULL);
                }
                if (pCreateBuf && pDestroyBuf) {
                    VkExternalMemoryBufferCreateInfo emb = {
                        VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO, NULL,
                        VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
                    };
                    VkBufferCreateInfo bci = {
                        VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, &emb, 0, 256,
                        VK_BUFFER_USAGE_TRANSFER_SRC_BIT, VK_SHARING_MODE_EXCLUSIVE, 0, NULL
                    };
                    VkBuffer buf = VK_NULL_HANDLE;
                    if (pCreateBuf(dev, &bci, NULL, &buf) == VK_SUCCESS && buf) pDestroyBuf(dev, buf, NULL);
                }
                if (pCreateSem && pDestroySem) {
                    VkExportSemaphoreWin32HandleInfoKHR_t ew = {
                        (VkStructureType)1000078001, NULL, NULL, 0x1F0003u, NULL
                    };
                    VkExportSemaphoreCreateInfo esc = {
                        VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_CREATE_INFO, &ew,
                        VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT
                    };
                    VkSemaphoreCreateInfo sci = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, &esc, 0 };
                    VkSemaphore sem = VK_NULL_HANDLE;
                    if (pCreateSem(dev, &sci, NULL, &sem) == VK_SUCCESS && sem) pDestroySem(dev, sem, NULL);
                }
                if (pCreateFence && pDestroyFence) {
                    VkExportFenceWin32HandleInfoKHR_t ew = {
                        (VkStructureType)1000114001, NULL, NULL, 0x1F0003u, NULL
                    };
                    VkExportFenceCreateInfo efc = {
                        VK_STRUCTURE_TYPE_EXPORT_FENCE_CREATE_INFO, &ew,
                        VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT
                    };
                    VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, &efc, 0 };
                    VkFence fnc = VK_NULL_HANDLE;
                    if (pCreateFence(dev, &fci, NULL, &fnc) == VK_SUCCESS && fnc) pDestroyFence(dev, fnc, NULL);
                }
                if (pDestroyDev) pDestroyDev(dev, NULL);
            }
        }
    }
    if (pDestroyInst) pDestroyInst(inst, NULL);
    FreeLibrary(vk);
}

/* ------------------------------------------------------------------ 2. DirectInput FindDevice + WriteEffectToFile + JoyConfig8 */
static const GUID kHidClass = { 0x745a17a0, 0x74d3, 0x11d0, { 0xb6, 0xfe, 0x00, 0xa0, 0xc9, 0x0f, 0x57, 0xda } };
static const GUID kIID_DI8W = { 0xBF798031, 0x483A, 0x4DA2, { 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00 } };
static const GUID kIID_DI8A = { 0xBF798030, 0x483A, 0x4DA2, { 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00 } };
static const GUID kIID_JoyConfig8 = { 0xEB0D7DFA, 0x1990, 0x4F27, { 0xB4, 0xD6, 0xED, 0xF2, 0xEE, 0xC4, 0xA4, 0x4C } };

static BOOL CALLBACK count_ffe_cb(LPCDIFILEEFFECT fe, LPVOID pv)
{
    int *n = (int *)pv;
    if (fe && fe->dwSize == sizeof(DIFILEEFFECT)) (*n)++;
    return DIENUM_CONTINUE;
}
static BOOL CALLBACK enum_types_cb(LPCWSTR name, LPVOID pv)
{
    int *n = (int *)pv;
    if (name) (*n)++;
    return DIENUM_CONTINUE;
}

static void test_dinput(void)
{
    typedef HRESULT (WINAPI *pfn_DI8Create)(HINSTANCE, DWORD, REFIID, LPVOID *, LPUNKNOWN);
    HMODULE di = LoadLibraryA("dinput8.dll");
    CHECK(di != NULL, "LoadLibrary(dinput8.dll)");
    if (!di) return;
    pfn_DI8Create pCreate = (pfn_DI8Create)(void *)GetProcAddress(di, "DirectInput8Create");
    CHECK(pCreate != NULL, "DirectInput8Create missing");
    if (!pCreate) { FreeLibrary(di); return; }

    IDirectInput8W *diw = NULL;
    HRESULT hr = pCreate(GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &kIID_DI8W, (void **)&diw, NULL);
    CHECK(SUCCEEDED(hr) && diw != NULL, "DirectInput8Create(W) hr=0x%08lx", (unsigned long)hr);
    if (diw) {
        /* H74-AV-05 + H74-LIM-01: FindDeviceW with >36000 WCHARs (no 32768 cap, no 260 truncation) */
        const size_t big_n = 36000;
        WCHAR *longw = (WCHAR *)malloc((big_n + 1) * sizeof(WCHAR));
        CHECK(longw != NULL, "malloc longw");
        if (longw) {
            for (size_t i = 0; i < big_n; i++) longw[i] = L'x';
            longw[big_n] = 0;
            GUID outg = {0};
            hr = IDirectInput8_FindDevice(diw, &kHidClass, longw, &outg);
            CHECK(hr == DIERR_DEVICENOTREG, "FindDeviceW(36000 chars) hr=0x%08lx", (unsigned long)hr);
            free(longw);
        }

        /* H74-AV-05: PAGE_NOACCESS cls / name / out -> E_POINTER (no host crash) */
        void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        if (na) {
            GUID outg = {0};
            hr = IDirectInput8_FindDevice(diw, (const GUID *)na, L"pad", &outg);
            CHECK(hr == E_POINTER, "FindDeviceW(bad cls) hr=0x%08lx", (unsigned long)hr);
            hr = IDirectInput8_FindDevice(diw, &kHidClass, (LPCWSTR)na, &outg);
            CHECK(hr == E_POINTER, "FindDeviceW(bad name) hr=0x%08lx", (unsigned long)hr);
            hr = IDirectInput8_FindDevice(diw, &kHidClass, L"pad", (GUID *)na);
            CHECK(hr == E_POINTER, "FindDeviceW(bad out) hr=0x%08lx", (unsigned long)hr);
            VirtualFree(na, 0, MEM_RELEASE);
        }

        /* H74-WSI-10: CreateDevice (make_device + build_objects) + H74-WSI-03: WriteEffectToFile round-trip */
        IDirectInputDevice8W *kbd = NULL;
        hr = IDirectInput8_CreateDevice(diw, &GUID_SysKeyboard, &kbd, NULL);
        CHECK(SUCCEEDED(hr) && kbd != NULL, "CreateDevice(SysKeyboard) hr=0x%08lx", (unsigned long)hr);
        if (kbd) {
            WCHAR tmpdir[MAX_PATH], ffe_path[MAX_PATH];
            DWORD dn = GetTempPathW(MAX_PATH, tmpdir);
            if (dn > 0 && dn < MAX_PATH - 40) {
                swprintf(ffe_path, MAX_PATH, L"%lsh74_eff_%lu.ffe", tmpdir, (unsigned long)GetCurrentProcessId());
                DWORD axes[2] = { 0, 4 };
                LONG dirs[2] = { 1000, -500 };
                DICONSTANTFORCE cf = { 5000 };
                DIENVELOPE env = { sizeof(DIENVELOPE), 1000, 50000, 1000, 50000 };
                DIEFFECT eff;
                memset(&eff, 0, sizeof eff);
                eff.dwSize = sizeof(DIEFFECT);
                eff.dwFlags = DIEFF_CARTESIAN | DIEFF_OBJECTOFFSETS;
                eff.dwDuration = 1000000;
                eff.dwGain = DI_FFNOMINALMAX;
                eff.dwTriggerButton = DIEB_NOTRIGGER;
                eff.cAxes = 2;
                eff.rgdwAxes = axes;
                eff.rglDirection = dirs;
                eff.lpEnvelope = &env;
                eff.cbTypeSpecificParams = sizeof(cf);
                eff.lpvTypeSpecificParams = &cf;

                DIFILEEFFECT fe;
                memset(&fe, 0, sizeof fe);
                fe.dwSize = sizeof(DIFILEEFFECT);
                fe.GuidEffect = GUID_ConstantForce;
                fe.lpDiEffect = &eff;
                strcpy(fe.szFriendlyName, "H74TestEffect");

                hr = IDirectInputDevice8_WriteEffectToFile(kbd, ffe_path, 1, &fe, 0);
                CHECK(hr == DI_OK, "WriteEffectToFile hr=0x%08lx", (unsigned long)hr);
                int seen_eff = 0;
                hr = IDirectInputDevice8_EnumEffectsInFile(kbd, ffe_path, count_ffe_cb, &seen_eff, 0);
                CHECK(hr == DI_OK && seen_eff == 1, "EnumEffectsInFile hr=0x%08lx seen=%d", (unsigned long)hr, seen_eff);
                DeleteFileW(ffe_path);
            }
            IDirectInputDevice8_Release(kbd);
        }

        /* H74-WSI-10: JoyConfig8::EnumTypes */
        typedef struct IJoyConfig8Vtbl {
            HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
            ULONG (WINAPI *AddRef)(void *);
            ULONG (WINAPI *Release)(void *);
            HRESULT (WINAPI *Acquire)(void *);
            HRESULT (WINAPI *Unacquire)(void *);
            HRESULT (WINAPI *SetCooperativeLevel)(void *, HWND, DWORD);
            HRESULT (WINAPI *SendNotify)(void *);
            HRESULT (WINAPI *EnumTypes)(void *, BOOL (CALLBACK *)(LPCWSTR, LPVOID), LPVOID);
        } IJoyConfig8Vtbl;
        typedef struct { const IJoyConfig8Vtbl *lpVtbl; } IJoyConfig8Obj;
        IJoyConfig8Obj *jc = NULL;
        hr = IDirectInput8_QueryInterface(diw, &kIID_JoyConfig8, (void **)&jc);
        CHECK(SUCCEEDED(hr) && jc != NULL, "QI(IDirectInputJoyConfig8) hr=0x%08lx", (unsigned long)hr);
        if (jc) {
            int ntypes = 0;
            hr = jc->lpVtbl->EnumTypes(jc, enum_types_cb, &ntypes);
            CHECK(SUCCEEDED(hr), "JoyConfig8::EnumTypes hr=0x%08lx", (unsigned long)hr);
            jc->lpVtbl->Release(jc);
        }
        IDirectInput8_Release(diw);
    }

    /* ANSI FindDeviceA with >36000 chars */
    IDirectInput8A *dia = NULL;
    hr = pCreate(GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &kIID_DI8A, (void **)&dia, NULL);
    CHECK(SUCCEEDED(hr) && dia != NULL, "DirectInput8Create(A) hr=0x%08lx", (unsigned long)hr);
    if (dia) {
        const size_t big_n = 36000;
        char *longa = (char *)malloc(big_n + 1);
        if (longa) {
            memset(longa, 'a', big_n);
            longa[big_n] = 0;
            GUID outg = {0};
            hr = IDirectInput8_FindDevice(dia, &kHidClass, longa, &outg);
            CHECK(hr == DIERR_DEVICENOTREG, "FindDeviceA(36000 chars) hr=0x%08lx", (unsigned long)hr);
            free(longa);
        }
        IDirectInput8_Release(dia);
    }
    FreeLibrary(di);
}

/* ------------------------------------------------------------------ 3. DirectDraw surface_free_one teardown */
static LONG g_priv_releases = 0;
typedef struct PrivUnk {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
} PrivUnk;
static HRESULT WINAPI priv_qi(IUnknown *s, REFIID r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI priv_addref(IUnknown *s) { return (ULONG)InterlockedIncrement(&((PrivUnk *)s)->refs); }
static ULONG WINAPI priv_release(IUnknown *s) {
    LONG n = InterlockedDecrement(&((PrivUnk *)s)->refs);
    if (n == 0) InterlockedIncrement(&g_priv_releases);
    return (ULONG)n;
}
static const IUnknownVtbl kPrivVtbl = { priv_qi, priv_addref, priv_release };

static void test_ddraw_teardown(void)
{
    typedef HRESULT (WINAPI *pfn_DDCreateEx)(GUID *, LPVOID *, REFIID, IUnknown *);
    HMODULE dd_mod = LoadLibraryA("ddraw.dll");
    if (!dd_mod) return;
    pfn_DDCreateEx pDDEx = (pfn_DDCreateEx)(void *)GetProcAddress(dd_mod, "DirectDrawCreateEx");
    if (!pDDEx) { FreeLibrary(dd_mod); return; }

    IDirectDraw7 *dd = NULL;
    HRESULT hr = pDDEx(NULL, (void **)&dd, &IID_IDirectDraw7, NULL);
    CHECK(SUCCEEDED(hr) && dd != NULL, "DirectDrawCreateEx hr=0x%08lx", (unsigned long)hr);
    if (dd) {
        hr = IDirectDraw7_SetCooperativeLevel(dd, NULL, DDSCL_NORMAL);
        CHECK(SUCCEEDED(hr), "DD7::SetCooperativeLevel hr=0x%08lx", (unsigned long)hr);
        DDSURFACEDESC2 d1, d2;
        memset(&d1, 0, sizeof d1);
        d1.dwSize = sizeof d1;
        d1.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
        d1.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
        d1.dwWidth = 32; d1.dwHeight = 32;
        d1.ddpfPixelFormat.dwSize = sizeof(DDPIXELFORMAT);
        d1.ddpfPixelFormat.dwFlags = DDPF_RGB | DDPF_PALETTEINDEXED8;
        d1.ddpfPixelFormat.dwRGBBitCount = 8;
        d2 = d1;

        IDirectDrawSurface7 *s1 = NULL, *s2 = NULL;
        hr = IDirectDraw7_CreateSurface(dd, &d1, &s1, NULL);
        CHECK(SUCCEEDED(hr) && s1 != NULL, "CreateSurface(s1) hr=0x%08lx", (unsigned long)hr);
        hr = IDirectDraw7_CreateSurface(dd, &d2, &s2, NULL);
        CHECK(SUCCEEDED(hr) && s2 != NULL, "CreateSurface(s2) hr=0x%08lx", (unsigned long)hr);
        if (s1 && s2) {
            IDirectDrawSurface7_AddAttachedSurface(s1, s2);
            PALETTEENTRY pe[256];
            memset(pe, 0, sizeof pe);
            IDirectDrawPalette *pal = NULL;
            if (SUCCEEDED(IDirectDraw7_CreatePalette(dd, DDPCAPS_8BIT, pe, &pal, NULL)) && pal) {
                IDirectDrawSurface7_SetPalette(s1, pal);
                IDirectDrawPalette_Release(pal);
            }
            PrivUnk pu = { &kPrivVtbl, 1 };
            GUID tag = { 0x12345678, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } };
            hr = IDirectDrawSurface7_SetPrivateData(s1, &tag, &pu, sizeof(void *), DDSPD_IUNKNOWNPOINTER);
            CHECK(SUCCEEDED(hr), "SetPrivateData(IUNKNOWNPOINTER) hr=0x%08lx", (unsigned long)hr);
            IDirectDrawSurface7_Release(s2);
            IDirectDrawSurface7_Release(s1);
            CHECK(pu.refs == 1, "surface_free_one did not release private IUnknown (refs=%ld)", (long)pu.refs);
            priv_release((IUnknown *)&pu);
            CHECK(g_priv_releases == 1, "PrivUnk final release count=%ld", (long)g_priv_releases);
        } else {
            if (s2) IDirectDrawSurface7_Release(s2);
            if (s1) IDirectDrawSurface7_Release(s1);
        }
        IDirectDraw7_Release(dd);
    }
    FreeLibrary(dd_mod);
}

/* ------------------------------------------------------------------ 4. WinMM wave/midi + DSound PrivateProps */
static const GUID kCLSID_DSPrivate = { 0x11ab3ec0, 0x25ec, 0x11d1, { 0xa4, 0xd8, 0x00, 0xc0, 0x4f, 0xc2, 0x8a, 0xca } };
static const GUID kDSPROPSETID_Dev = { 0x84624f82, 0x25ec, 0x11d1, { 0xa4, 0xd8, 0x00, 0xc0, 0x4f, 0xc2, 0x8a, 0xca } };
static const GUID kIID_IKsPropertySet = { 0x31efac30, 0x515c, 0x11d0, { 0xa9, 0xaa, 0x00, 0xaa, 0x00, 0x61, 0xbe, 0x93 } };

static void test_audio_and_dsound_props(void)
{
    /* H74-WSI-07: waveOutOpen / waveInOpen */
    WAVEFORMATEX pcm = { WAVE_FORMAT_PCM, 1, 44100, 88200, 2, 16, 0 };
    if (waveOutGetNumDevs() > 0) {
        HWAVEOUT hwo = NULL;
        MMRESULT r = waveOutOpen(&hwo, WAVE_MAPPER, &pcm, 0, 0, CALLBACK_NULL);
        CHECK(r == MMSYSERR_NOERROR && hwo != NULL, "waveOutOpen -> %u", (unsigned)r);
        if (hwo) waveOutClose(hwo);
    }
    if (waveInGetNumDevs() > 0) {
        HWAVEIN hwi = NULL;
        MMRESULT r = waveInOpen(&hwi, WAVE_MAPPER, &pcm, 0, 0, CALLBACK_NULL);
        CHECK(r == MMSYSERR_NOERROR && hwi != NULL, "waveInOpen -> %u", (unsigned)r);
        if (hwi) waveInClose(hwi);
    }
    /* H74-WSI-08: midiStreamOpen / midiInOpen */
    if (midiOutGetNumDevs() > 0) {
        HMIDISTRM hms = NULL;
        UINT id = 0;
        MMRESULT r = midiStreamOpen(&hms, &id, 1, 0, 0, CALLBACK_NULL);
        if (r == MMSYSERR_NOERROR && hms) midiStreamClose(hms);
    }
    if (midiInGetNumDevs() > 0) {
        HMIDIIN hmi = NULL;
        MMRESULT r = midiInOpen(&hmi, 0, 0, 0, CALLBACK_NULL);
        if (r == MMSYSERR_NOERROR && hmi) midiInClose(hmi);
    }

    /* H74-WSI-11: DirectSoundPrivate interface_path / narrow */
    HMODULE ds = LoadLibraryA("dsound.dll");
    if (ds) {
        typedef HRESULT (WINAPI *pfn_DGCO)(REFCLSID, REFIID, void **);
        pfn_DGCO pDgco = (pfn_DGCO)(void *)GetProcAddress(ds, "DllGetClassObject");
        if (pDgco) {
            IClassFactory *cf = NULL;
            if (SUCCEEDED(pDgco(&kCLSID_DSPrivate, &IID_IClassFactory, (void **)&cf)) && cf) {
                typedef struct KsPropVtbl {
                    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
                    ULONG (WINAPI *AddRef)(void *);
                    ULONG (WINAPI *Release)(void *);
                    HRESULT (WINAPI *Get)(void *, REFGUID, ULONG, void *, ULONG, void *, ULONG, ULONG *);
                } KsPropVtbl;
                typedef struct { const KsPropVtbl *lpVtbl; } KsPropObj;
                KsPropObj *ks = NULL;
                if (SUCCEEDED(IClassFactory_CreateInstance(cf, NULL, &kIID_IKsPropertySet, (void **)&ks)) && ks) {
                    struct { ULONG Type, DataFlow; GUID DeviceId; LPWSTR Description, Module, Interface; ULONG WaveDeviceId; } dw;
                    struct { ULONG Type, DataFlow; GUID DeviceId; LPSTR Description, Module, Interface; ULONG WaveDeviceId; } da;
                    memset(&dw, 0, sizeof dw);
                    memset(&da, 0, sizeof da);
                    ULONG ret = 0;
                    HRESULT hrw = ks->lpVtbl->Get(ks, &kDSPROPSETID_Dev, 2 /* DESCRIPTION_W */, NULL, 0, &dw, sizeof dw, &ret);
                    HRESULT hra = ks->lpVtbl->Get(ks, &kDSPROPSETID_Dev, 1 /* DESCRIPTION_A */, NULL, 0, &da, sizeof da, &ret);
                    if (SUCCEEDED(hrw)) CHECK(dw.Interface != NULL && dw.Interface[0] != 0, "DSPrivate DESCRIPTION_W empty interface");
                    if (SUCCEEDED(hra)) CHECK(da.Interface != NULL && da.Interface[0] != 0, "DSPrivate DESCRIPTION_A empty interface");
                    ks->lpVtbl->Release(ks);
                }
                IClassFactory_Release(cf);
            }
        }
        FreeLibrary(ds);
    }

    /* H74-WSI-13: XAudio2 open_device error path */
    HMODULE xa = LoadLibraryA("xaudio2_9.dll");
    if (xa) {
        typedef HRESULT (WINAPI *pfn_XA2Create)(void **, UINT32, UINT32);
        pfn_XA2Create pXa = (pfn_XA2Create)(void *)GetProcAddress(xa, "XAudio2Create");
        if (pXa) {
            typedef struct {
                HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
                ULONG (WINAPI *AddRef)(void *);
                ULONG (WINAPI *Release)(void *);
                HRESULT (WINAPI *RegCb)(void *, void *);
                void (WINAPI *UnregCb)(void *, void *);
                HRESULT (WINAPI *CreateSrc)(void *, void **, void *, UINT32, float, void *, void *, void *);
                HRESULT (WINAPI *CreateSub)(void *, void **, UINT32, UINT32, UINT32, UINT32, void *, void *);
                HRESULT (WINAPI *CreateMaster)(void *, void **, UINT32, UINT32, UINT32, LPCWSTR, void *, UINT32);
            } IXA2Vtbl;
            typedef struct { const IXA2Vtbl *lpVtbl; } IXA2Obj;
            IXA2Obj *obj = NULL;
            if (SUCCEEDED(pXa((void **)&obj, 0, 1)) && obj) {
                void *mv = NULL;
                HRESULT hr = obj->lpVtbl->CreateMaster(obj, &mv, 2, 48000, 0, L"nonexistent-h74-device-id", NULL, 6);
                CHECK(FAILED(hr), "CreateMasteringVoice(nonexistent) unexpectedly succeeded");
                obj->lpVtbl->Release(obj);
            }
        }
        FreeLibrary(xa);
    }
}

/* ------------------------------------------------------------------ 5. D3DCompiler + OpenGL + RawInput + Wintab + RIM */
static void test_d3dc_gl_input(void)
{
    /* H74-WSI-11 + H74-LIM-01: D3DCompileFromFile + D3DReturnFailure1 (>256 chars + PAGE_NOACCESS) */
    HMODULE d3dc = LoadLibraryA("d3dcompiler_47.dll");
    if (d3dc) {
        typedef HRESULT (WINAPI *pfn_RetFail)(HRESULT, DWORD, const char *);
        typedef HRESULT (WINAPI *pfn_CompFile)(LPCWSTR, const void *, void *, LPCSTR, LPCSTR, UINT, UINT, void **, void **);
        pfn_RetFail pRf = (pfn_RetFail)(void *)GetProcAddress(d3dc, "D3DReturnFailure1");
        if (pRf) {
            char longf[600];
            memset(longf, 'f', sizeof(longf) - 1);
            longf[sizeof(longf) - 1] = 0;
            CHECK(pRf(E_FAIL, 42, longf) == E_FAIL, "D3DReturnFailure1(longf)");
            void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
            if (na) {
                CHECK(pRf(E_FAIL, 43, (const char *)na) == E_FAIL, "D3DReturnFailure1(PAGE_NOACCESS)");
                VirtualFree(na, 0, MEM_RELEASE);
            }
        }
        pfn_CompFile pCf = (pfn_CompFile)(void *)GetProcAddress(d3dc, "D3DCompileFromFile");
        if (pCf) {
            WCHAR tmpdir[MAX_PATH], hlsl[MAX_PATH];
            DWORD dn = GetTempPathW(MAX_PATH, tmpdir);
            if (dn > 0 && dn < MAX_PATH - 40) {
                swprintf(hlsl, MAX_PATH, L"%lsh74_vs_%lu.hlsl", tmpdir, (unsigned long)GetCurrentProcessId());
                HANDLE f = CreateFileW(hlsl, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                if (f != INVALID_HANDLE_VALUE) {
                    const char *code = "float4 main(float4 p : POSITION) : SV_POSITION { return p; }\n";
                    DWORD w = 0;
                    WriteFile(f, code, (DWORD)strlen(code), &w, NULL);
                    CloseHandle(f);
                    IUnknown *blob = NULL, *err = NULL;
                    HRESULT hr = pCf(hlsl, NULL, NULL, "main", "vs_4_0", 0, 0, (void **)&blob, (void **)&err);
                    if (SUCCEEDED(hr) && blob) IUnknown_Release(blob);
                    if (err) IUnknown_Release(err);
                    DeleteFileW(hlsl);
                }
            }
        }
        FreeLibrary(d3dc);
    }

    /* H74-WSI-14: OpenGL wglCreateContextAttribsARB (stack egl_attrs) + wglShareLists */
    WNDCLASSW wc = { 0 };
    wc.style = CS_OWNDC;
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"h74_wsi_gl";
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, wc.lpszClassName, L"h74", WS_POPUP, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    if (h) {
        HDC dc = GetDC(h);
        if (dc) {
            PIXELFORMATDESCRIPTOR pfd = { sizeof pfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32 };
            int fmt = ChoosePixelFormat(dc, &pfd);
            if (fmt > 0 && SetPixelFormat(dc, fmt, &pfd)) {
                HGLRC rc1 = wglCreateContext(dc);
                if (rc1 && wglMakeCurrent(dc, rc1)) {
                    typedef HGLRC (WINAPI *pfn_CreateAttribs)(HDC, HGLRC, const int *);
                    pfn_CreateAttribs pCA = (pfn_CreateAttribs)(void *)wglGetProcAddress("wglCreateContextAttribsARB");
                    if (pCA) {
                        const int att32[] = { 0x2091, 3, 0x2092, 2, 0x9126, 1, 0 };
                        HGLRC rc2 = pCA(dc, NULL, att32);
                        if (rc2) {
                            HGLRC rc3 = pCA(dc, NULL, att32);
                            if (rc3) {
                                CHECK(wglShareLists(rc2, rc3) == TRUE, "wglShareLists(rc2, rc3)");
                                wglDeleteContext(rc3);
                            }
                            wglDeleteContext(rc2);
                        }
                    }
                    wglMakeCurrent(NULL, NULL);
                    wglDeleteContext(rc1);
                }
            }
            ReleaseDC(h, dc);
        }

        /* H74-WSI-02: GetRawInputBuffer */
        UINT cb = 0;
        UINT rn = GetRawInputBuffer(NULL, &cb, sizeof(RAWINPUTHEADER));
        CHECK(rn != (UINT)-1, "GetRawInputBuffer(query) failed");

        /* H74-AV-07: wintab32 WTOpenW / WTClose */
        HMODULE wt = LoadLibraryA("wintab32.dll");
        if (wt) {
            typedef UINT (WINAPI *pfn_WTInfoW)(UINT, UINT, void *);
            typedef HANDLE (WINAPI *pfn_WTOpenW)(HWND, void *, BOOL);
            typedef BOOL (WINAPI *pfn_WTClose)(HANDLE);
            pfn_WTInfoW pInfo = (pfn_WTInfoW)(void *)GetProcAddress(wt, "WTInfoW");
            pfn_WTOpenW pOpen = (pfn_WTOpenW)(void *)GetProcAddress(wt, "WTOpenW");
            pfn_WTClose pClose = (pfn_WTClose)(void *)GetProcAddress(wt, "WTClose");
            if (pInfo && pOpen && pClose) {
                BYTE lc[512];
                memset(lc, 0, sizeof lc);
                if (pInfo(3 /* WTI_DEFCONTEXT */, 0, lc) > 0) {
                    HANDLE hctx = pOpen(h, lc, TRUE);
                    CHECK(hctx != NULL, "WTOpenW failed");
                    if (hctx) CHECK(pClose(hctx), "WTClose failed");
                }
            }
            FreeLibrary(wt);
        }
        DestroyWindow(h);
    }

    /* H74-AV-07: RIMRegisterForInput / RIMAddInputObserver */
    HMODULE u32 = GetModuleHandleA("user32.dll");
    if (u32) {
        typedef LONG (WINAPI *pfn_RimReg)(DWORD, const void *, DWORD, DWORD, HANDLE, void *, void *, DWORD, HANDLE *);
        typedef LONG (WINAPI *pfn_RimUnreg)(HANDLE);
        typedef LONG (WINAPI *pfn_RimAddObs)(void *, DWORD, HANDLE, DWORD, DWORD, DWORD, DWORD, HANDLE *);
        typedef LONG (WINAPI *pfn_RimRemObs)(HANDLE);
        pfn_RimReg pReg = (pfn_RimReg)(void *)GetProcAddress(u32, "RIMRegisterForInput");
        pfn_RimUnreg pUnreg = (pfn_RimUnreg)(void *)GetProcAddress(u32, "RIMUnregisterForInput");
        pfn_RimAddObs pAddObs = (pfn_RimAddObs)(void *)GetProcAddress(u32, "RIMAddInputObserver");
        pfn_RimRemObs pRemObs = (pfn_RimRemObs)(void *)GetProcAddress(u32, "RIMRemoveInputObserver");
        if (pReg && pUnreg) {
            HANDLE hrim = NULL;
            LONG st = pReg(1 /* RIM_INPUT_TYPE_MOUSE */, NULL, 0, 0, NULL, NULL, NULL, 0, &hrim);
            CHECK(st == 0 && hrim != NULL, "RIMRegisterForInput st=0x%08lx", (unsigned long)st);
            if (hrim) CHECK(pUnreg(hrim) == 0, "RIMUnregisterForInput");
        }
        if (pAddObs && pRemObs) {
            BYTE msgbuf[256];
            HANDLE hobs = NULL;
            LONG st = pAddObs(msgbuf, sizeof msgbuf, NULL, 1, 0, 0, 0, &hobs);
            CHECK(st == 0 && hobs != NULL, "RIMAddInputObserver st=0x%08lx", (unsigned long)st);
            if (hobs) CHECK(pRemObs(hobs) == 0, "RIMRemoveInputObserver");
        }
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_vulkan_deques_and_maps();
    test_dinput();
    test_ddraw_teardown();
    test_audio_and_dsound_props();
    test_d3dc_gl_input();
    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_H74_P1_WSI_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H74_P1_WSI_1440 OK\n");
    return 0;
}

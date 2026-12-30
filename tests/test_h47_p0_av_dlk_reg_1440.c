/* Bug Hunt 47 regression test (w1440-h47-p0-av-dlk-reg):
 *   1. H47-AV-01 (winrt_net.cpp, audio.cpp, upnp.cpp):
 *      - Post-writeback live guest *out re-read UAF/double-release & raw *out poke-fault leak:
 *        CreateEndpointPairFromSockAddrs, IAudioSessionManager2::GetSessionEnumerator,
 *        IUPnPDevices::get__NewEnum under NULL, PAGE_READONLY, concurrent VirtualProtect flip,
 *        and concurrent *out zeroing races (never returning E_OUTOFMEMORY or crashing).
 *   2. H47-DLK-01 (vulkan32.h, i386):
 *      - Sharded vk32_gpl_shards / vk32_sec_cb_shards rwlock SuspendThread stress when Vulkan ICD
 *        is available (secondary VkCommandBuffer alloc/begin/free under concurrent SuspendThread).
 *   3. H47-DLK-02 (debugapi.cpp):
 *      - ev_lock()/ev_unlock() FUTEX_WAKE(1) with tt_blocked_futex armed: debugged child runs
 *        concurrent OutputDebugStringA workers while SuspendThread & TerminateThread hit waiters.
 *   4. H47-DLK-03 (httpapi.cpp):
 *      - abandon_io_stop (at_end=true) deferred reap: racing TerminateThread against HttpTerminate
 *        stopping io_thread_main while another thread races HttpInitialize/HttpAddUrl, followed
 *        by clean recovery and re-start/stop of the HTTP server engine.
 *   5. H47-DLK-04 (schannel.cpp):
 *      - tls_scratch_wipe_retire (at_end=true): repeated SEH AV unwinds in EncryptMessage &
 *        DecryptMessage plus TerminateThread mid-encrypt/decrypt without calling glibc free()
 *        inside at_end=true, followed by retired list drain & valid TLS record round-trip.
 */
#define SECURITY_WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <http.h>
#include <security.h>
#include <schannel.h>
#include <wincrypt.h>
#include <setjmp.h>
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

/* ================================================================ 1. H47-AV-01 */

typedef HRESULT (WINAPI *pfn_CreateEndpointPairFromSockAddrs)(const void *local_sa, const void *remote_sa, IUnknown **out);

typedef struct {
    IUnknown **slot;
    volatile LONG stop;
    volatile LONG mode; /* 0 = flip RO/RW, 1 = zero slot */
} OutRacer;

static DWORD WINAPI out_racer_thread(void *arg)
{
    OutRacer *r = (OutRacer *)arg;
    DWORD oldp = 0;
    unsigned it = 0;
    while (!InterlockedCompareExchange(&r->stop, 0, 0)) {
        if (InterlockedCompareExchange(&r->mode, 0, 0) == 0) {
            VirtualProtect(r->slot, 4096, (it & 1) ? PAGE_READONLY : PAGE_READWRITE, &oldp);
        } else {
            IUnknown *old = (IUnknown *)InterlockedExchangePointer((PVOID volatile *)r->slot, NULL);
            if (old) old->lpVtbl->Release(old);
        }
        it++;
        if ((it & 31) == 0) SwitchToThread();
    }
    VirtualProtect(r->slot, 4096, PAGE_READWRITE, &oldp);
    if (InterlockedCompareExchange(&r->mode, 0, 0) != 0) {
        IUnknown *rem = (IUnknown *)InterlockedExchangePointer((PVOID volatile *)r->slot, NULL);
        if (rem) rem->lpVtbl->Release(rem);
    }
    return 0;
}

static void run_out_races(const char *tag, HRESULT (*call_fn)(void *ctx, IUnknown **out), void *ctx)
{
    IUnknown **page = (IUnknown **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "%s VirtualAlloc", tag);
    if (!page) return;

    /* 1a. Normal call */
    *page = (IUnknown *)(uintptr_t)0xdeadbeefu;
    HRESULT hr = call_fn(ctx, page);
    CHECK(hr == S_OK && *page != NULL, "%s normal hr=%#lx", tag, (unsigned long)hr);
    if (hr == S_OK && *page) { (*page)->lpVtbl->Release(*page); *page = NULL; }

    /* 1b. NULL out */
    hr = call_fn(ctx, NULL);
    CHECK(hr == E_POINTER, "%s NULL out hr=%#lx", tag, (unsigned long)hr);

    /* 1c. PAGE_READONLY out */
    DWORD oldp = 0;
    VirtualProtect(page, 4096, PAGE_READONLY, &oldp);
    hr = call_fn(ctx, page);
    CHECK(hr == E_POINTER, "%s RO out hr=%#lx", tag, (unsigned long)hr);
    VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);

    /* 1d. Concurrent VirtualProtect RO/RW flip race */
    OutRacer racer = { page, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, out_racer_thread, &racer, 0, NULL);
    CHECK(th != NULL, "%s flip racer CreateThread", tag);
    IUnknown *seen[200];
    int nseen = 0, bad_hr = 0;
    for (int i = 0; i < 200; i++) {
        hr = call_fn(ctx, page);
        if (hr == S_OK) {
            IUnknown *obj = *(IUnknown *volatile *)page;
            if (obj && nseen < 200) seen[nseen++] = obj;
        } else if (hr != E_POINTER) {
            bad_hr++;
        }
    }
    InterlockedExchange(&racer.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
    *page = NULL;
    for (int i = 0; i < nseen; i++) {
        if (seen[i]) seen[i]->lpVtbl->Release(seen[i]);
    }
    CHECK(bad_hr == 0, "%s flip race unexpected hr count=%d", tag, bad_hr);

    /* 1e. Concurrent *out zeroing race (catches post-writeback live *out re-read UAF/E_OUTOFMEMORY!) */
    VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
    *page = NULL;
    racer.stop = 0;
    racer.mode = 1;
    th = CreateThread(NULL, 0, out_racer_thread, &racer, 0, NULL);
    CHECK(th != NULL, "%s zero racer CreateThread", tag);
    int oom_hr = 0, other_hr = 0;
    for (int i = 0; i < 300; i++) {
        hr = call_fn(ctx, page);
        if (hr == S_OK) {
            IUnknown *obj = (IUnknown *)InterlockedExchangePointer((PVOID volatile *)page, NULL);
            if (obj) obj->lpVtbl->Release(obj);
        } else if (hr == E_OUTOFMEMORY) {
            oom_hr++;
        } else {
            other_hr++;
        }
    }
    InterlockedExchange(&racer.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CHECK(oom_hr == 0 && other_hr == 0, "%s zero race oom=%d other=%d", tag, oom_hr, other_hr);

    VirtualFree(page, 0, MEM_RELEASE);
}

typedef struct {
    pfn_CreateEndpointPairFromSockAddrs fn;
    struct sockaddr_in lsa, rsa;
} WinrtEpCtx;

static HRESULT call_winrt_ep(void *vctx, IUnknown **out)
{
    WinrtEpCtx *c = (WinrtEpCtx *)vctx;
    return c->fn(&c->lsa, &c->rsa, out);
}

/* Minimal COM interfaces for audio.cpp & upnp.cpp */
typedef struct IMMDevice_t IMMDevice_t;
typedef struct IMMDeviceEnumerator_t IMMDeviceEnumerator_t;
typedef struct IAudioSessionManager2_t IAudioSessionManager2_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMMDeviceEnumerator_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMMDeviceEnumerator_t *);
    ULONG   (WINAPI *Release)(IMMDeviceEnumerator_t *);
    HRESULT (WINAPI *EnumAudioEndpoints)(IMMDeviceEnumerator_t *, int, DWORD, void **);
    HRESULT (WINAPI *GetDefaultAudioEndpoint)(IMMDeviceEnumerator_t *, int, int, IMMDevice_t **);
} IMMDeviceEnumeratorVtbl_t;
struct IMMDeviceEnumerator_t { IMMDeviceEnumeratorVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMMDevice_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMMDevice_t *);
    ULONG   (WINAPI *Release)(IMMDevice_t *);
    HRESULT (WINAPI *Activate)(IMMDevice_t *, REFIID, DWORD, void *, void **);
} IMMDeviceVtbl_t;
struct IMMDevice_t { IMMDeviceVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAudioSessionManager2_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAudioSessionManager2_t *);
    ULONG   (WINAPI *Release)(IAudioSessionManager2_t *);
    HRESULT (WINAPI *GetAudioSessionControl)(IAudioSessionManager2_t *, const GUID *, DWORD, void **);
    HRESULT (WINAPI *GetSimpleAudioVolume)(IAudioSessionManager2_t *, const GUID *, DWORD, void **);
    HRESULT (WINAPI *GetSessionEnumerator)(IAudioSessionManager2_t *, IUnknown **);
} IAudioSessionManager2Vtbl_t;
struct IAudioSessionManager2_t { IAudioSessionManager2Vtbl_t *lpVtbl; };

static HRESULT call_audio_sess_enum(void *vctx, IUnknown **out)
{
    IAudioSessionManager2_t *mgr = (IAudioSessionManager2_t *)vctx;
    return mgr->lpVtbl->GetSessionEnumerator(mgr, out);
}

typedef struct IUPnPDevices_t IUPnPDevices_t;
typedef struct IUPnPDeviceFinder_t IUPnPDeviceFinder_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IUPnPDeviceFinder_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IUPnPDeviceFinder_t *);
    ULONG   (WINAPI *Release)(IUPnPDeviceFinder_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(IUPnPDeviceFinder_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IUPnPDeviceFinder_t *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IUPnPDeviceFinder_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IUPnPDeviceFinder_t *, DISPID, REFIID, LCID, WORD, void *, void *, void *, UINT *);
    HRESULT (WINAPI *FindByType)(IUPnPDeviceFinder_t *, BSTR, DWORD, IUPnPDevices_t **);
} IUPnPDeviceFinderVtbl_t;
struct IUPnPDeviceFinder_t { IUPnPDeviceFinderVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IUPnPDevices_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IUPnPDevices_t *);
    ULONG   (WINAPI *Release)(IUPnPDevices_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(IUPnPDevices_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IUPnPDevices_t *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IUPnPDevices_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IUPnPDevices_t *, DISPID, REFIID, LCID, WORD, void *, void *, void *, UINT *);
    HRESULT (WINAPI *get_Count)(IUPnPDevices_t *, LONG *);
    HRESULT (WINAPI *get__NewEnum)(IUPnPDevices_t *, IUnknown **);
} IUPnPDevicesVtbl_t;
struct IUPnPDevices_t { IUPnPDevicesVtbl_t *lpVtbl; };

static HRESULT call_upnp_enum(void *vctx, IUnknown **out)
{
    IUPnPDevices_t *devs = (IUPnPDevices_t *)vctx;
    return devs->lpVtbl->get__NewEnum(devs, out);
}

static void test_h47_av01(void)
{
    /* 1. winrt_net: CreateEndpointPairFromSockAddrs */
    HMODULE hwn = LoadLibraryA("windows.networking.hostname.dll");
    CHECK(hwn != NULL, "LoadLibrary windows.networking.hostname.dll");
    if (hwn) {
        pfn_CreateEndpointPairFromSockAddrs fn =
            (pfn_CreateEndpointPairFromSockAddrs)GetProcAddress(hwn, "CreateEndpointPairFromSockAddrs");
        CHECK(fn != NULL, "GetProcAddress CreateEndpointPairFromSockAddrs");
        if (fn) {
            WinrtEpCtx ctx;
            memset(&ctx, 0, sizeof ctx);
            ctx.fn = fn;
            ctx.lsa.sin_family = AF_INET;
            ctx.lsa.sin_addr.s_addr = htonl(0x7F000001u);
            ctx.lsa.sin_port = htons(12345);
            ctx.rsa.sin_family = AF_INET;
            ctx.rsa.sin_addr.s_addr = htonl(0x7F000001u);
            ctx.rsa.sin_port = htons(54321);
            run_out_races("winrt_net.CreateEndpointPairFromSockAddrs", call_winrt_ep, &ctx);
        }
        FreeLibrary(hwn);
    }

    HRESULT chr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(chr), "CoInitializeEx hr=%#lx", (unsigned long)chr);

    /* 2. audio.cpp: IAudioSessionManager2::GetSessionEnumerator */
    {
        static const GUID clsid_mmd = { 0xbcde0395, 0xe52f, 0x467c, { 0x8e,0x3d,0xc4,0x57,0x92,0x91,0x69,0x2e } };
        static const GUID iid_mmd   = { 0xa95664d2, 0x9614, 0x4f35, { 0xa7,0x46,0xde,0x8d,0xb6,0x36,0x17,0xe6 } };
        static const GUID iid_asm2  = { 0x77aa99a0, 0x1bd6, 0x484f, { 0x8b,0xc7,0x2c,0x65,0x4c,0x9a,0x9b,0x6f } };
        IMMDeviceEnumerator_t *en = NULL;
        HRESULT hr = CoCreateInstance(&clsid_mmd, NULL, CLSCTX_ALL, &iid_mmd, (void **)&en);
        CHECK(hr == S_OK && en != NULL, "CoCreateInstance MMDeviceEnumerator hr=%#lx", (unsigned long)hr);
        if (hr == S_OK && en) {
            IMMDevice_t *dev = NULL;
            hr = en->lpVtbl->GetDefaultAudioEndpoint(en, 0, 0, &dev);
            CHECK(hr == S_OK && dev != NULL, "GetDefaultAudioEndpoint hr=%#lx", (unsigned long)hr);
            if (hr == S_OK && dev) {
                IAudioSessionManager2_t *mgr = NULL;
                hr = dev->lpVtbl->Activate(dev, &iid_asm2, CLSCTX_ALL, NULL, (void **)&mgr);
                CHECK(hr == S_OK && mgr != NULL, "Activate IAudioSessionManager2 hr=%#lx", (unsigned long)hr);
                if (hr == S_OK && mgr) {
                    run_out_races("audio.GetSessionEnumerator", call_audio_sess_enum, mgr);
                    mgr->lpVtbl->Release(mgr);
                }
                dev->lpVtbl->Release(dev);
            }
            en->lpVtbl->Release(en);
        }
    }

    /* 3. upnp.cpp: IUPnPDevices::get__NewEnum */
    {
        static const GUID clsid_upnp = { 0xe2085f28, 0xfeb7, 0x404a, { 0xb8,0xe7,0xe6,0x59,0xbd,0xea,0xaa,0x02 } };
        static const GUID iid_upnp   = { 0xadda3d55, 0x6f72, 0x4319, { 0xbf,0xf9,0x18,0x60,0x0a,0x53,0x9b,0x10 } };
        IUPnPDeviceFinder_t *finder = NULL;
        HRESULT hr = CoCreateInstance(&clsid_upnp, NULL, CLSCTX_ALL, &iid_upnp, (void **)&finder);
        CHECK(hr == S_OK && finder != NULL, "CoCreateInstance UPnPDeviceFinder hr=%#lx", (unsigned long)hr);
        if (hr == S_OK && finder) {
            BSTR uri = SysAllocString(L"upnp:rootdevice");
            IUPnPDevices_t *devs = NULL;
            hr = finder->lpVtbl->FindByType(finder, uri, 0, &devs);
            SysFreeString(uri);
            CHECK(hr == S_OK && devs != NULL, "FindByType hr=%#lx", (unsigned long)hr);
            if (hr == S_OK && devs) {
                run_out_races("upnp.get__NewEnum", call_upnp_enum, devs);
                devs->lpVtbl->Release(devs);
            }
            finder->lpVtbl->Release(finder);
        }
    }

    if (SUCCEEDED(chr)) CoUninitialize();
}

/* ================================================================ 2. H47-DLK-01 (Vulkan i386 sharded rwlocks) */

typedef int32_t VkResult_t;
typedef uint32_t VkStructureType_t;
typedef uint32_t VkFlags_t;
typedef void *VkInstance_t;
typedef void *VkPhysicalDevice_t;
typedef void *VkDevice_t;
typedef uint64_t VkCommandPool_t;
typedef void *VkCommandBuffer_t;

typedef struct {
    VkStructureType_t sType;
    const void *pNext;
    VkFlags_t flags;
    const void *pApplicationInfo;
    uint32_t enabledLayerCount;
    const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames;
} VkInstanceCreateInfo_t;

typedef struct {
    VkStructureType_t sType;
    const void *pNext;
    VkFlags_t flags;
    uint32_t queueFamilyIndex;
    uint32_t queueCount;
    const float *pQueuePriorities;
} VkDeviceQueueCreateInfo_t;

typedef struct {
    VkStructureType_t sType;
    const void *pNext;
    VkFlags_t flags;
    uint32_t queueCreateInfoCount;
    const VkDeviceQueueCreateInfo_t *pQueueCreateInfos;
    uint32_t enabledLayerCount;
    const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames;
    const void *pEnabledFeatures;
} VkDeviceCreateInfo_t;

typedef struct {
    VkStructureType_t sType;
    const void *pNext;
    VkFlags_t flags;
    uint32_t queueFamilyIndex;
} VkCommandPoolCreateInfo_t;

typedef struct {
    VkStructureType_t sType;
    const void *pNext;
    VkCommandPool_t commandPool;
    uint32_t level;
    uint32_t commandBufferCount;
} VkCommandBufferAllocateInfo_t;

typedef struct {
    VkStructureType_t sType;
    const void *pNext;
    uint64_t renderPass;
    uint32_t subpass;
    uint64_t framebuffer;
    uint32_t occlusionQueryEnable;
    VkFlags_t queryFlags;
    VkFlags_t pipelineStatistics;
} VkCommandBufferInheritanceInfo_t;

typedef struct {
    VkStructureType_t sType;
    const void *pNext;
    VkFlags_t flags;
    const VkCommandBufferInheritanceInfo_t *pInheritanceInfo;
} VkCommandBufferBeginInfo_t;

typedef VkResult_t (WINAPI *pfn_vkCreateInstance)(const VkInstanceCreateInfo_t *, const void *, VkInstance_t *);
typedef void       (WINAPI *pfn_vkDestroyInstance)(VkInstance_t, const void *);
typedef VkResult_t (WINAPI *pfn_vkEnumeratePhysicalDevices)(VkInstance_t, uint32_t *, VkPhysicalDevice_t *);
typedef VkResult_t (WINAPI *pfn_vkCreateDevice)(VkPhysicalDevice_t, const VkDeviceCreateInfo_t *, const void *, VkDevice_t *);
typedef void       (WINAPI *pfn_vkDestroyDevice)(VkDevice_t, const void *);
typedef VkResult_t (WINAPI *pfn_vkCreateCommandPool)(VkDevice_t, const VkCommandPoolCreateInfo_t *, const void *, VkCommandPool_t *);
typedef void       (WINAPI *pfn_vkDestroyCommandPool)(VkDevice_t, VkCommandPool_t, const void *);
typedef VkResult_t (WINAPI *pfn_vkAllocateCommandBuffers)(VkDevice_t, const VkCommandBufferAllocateInfo_t *, VkCommandBuffer_t *);
typedef void       (WINAPI *pfn_vkFreeCommandBuffers)(VkDevice_t, VkCommandPool_t, uint32_t, const VkCommandBuffer_t *);
typedef VkResult_t (WINAPI *pfn_vkBeginCommandBuffer)(VkCommandBuffer_t, const VkCommandBufferBeginInfo_t *);
typedef VkResult_t (WINAPI *pfn_vkEndCommandBuffer)(VkCommandBuffer_t);

typedef struct {
    VkDevice_t dev;
    pfn_vkCreateCommandPool create_pool;
    pfn_vkDestroyCommandPool destroy_pool;
    pfn_vkAllocateCommandBuffers alloc_cb;
    pfn_vkFreeCommandBuffers free_cb;
    pfn_vkBeginCommandBuffer begin_cb;
    pfn_vkEndCommandBuffer end_cb;
    volatile LONG iters_done;
    volatile LONG failed;
} VkCbWorkerArg;

static DWORD WINAPI vk_cb_worker(void *varg)
{
    VkCbWorkerArg *a = (VkCbWorkerArg *)varg;
    VkCommandPoolCreateInfo_t pci = { 39 /* VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO */, NULL, 2 /* RESET_CB */, 0 };
    VkCommandPool_t pool = 0;
    if (a->create_pool(a->dev, &pci, NULL, &pool) != 0 || !pool) {
        InterlockedExchange(&a->failed, 1);
        return 1;
    }
    for (int i = 0; i < 64; i++) {
        VkCommandBuffer_t cbs[8] = {0};
        VkCommandBufferAllocateInfo_t ai = { 40 /* VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO */, NULL, pool, 1 /* SECONDARY */, 8 };
        if (a->alloc_cb(a->dev, &ai, cbs) != 0) { InterlockedExchange(&a->failed, 2); break; }
        VkCommandBufferInheritanceInfo_t inh = { 41 /* VK_STRUCTURE_TYPE_COMMAND_BUFFER_INHERITANCE_INFO */, NULL, 0, 0, 0, 0, 0, 0 };
        VkCommandBufferBeginInfo_t bi = { 42 /* VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO */, NULL, 0, &inh };
        for (int k = 0; k < 8; k++) {
            if (a->begin_cb(cbs[k], &bi) == 0) a->end_cb(cbs[k]);
        }
        a->free_cb(a->dev, pool, 8, cbs);
        InterlockedIncrement(&a->iters_done);
    }
    a->destroy_pool(a->dev, pool, NULL);
    return 0;
}

static void test_h47_dlk01(void)
{
    HMODULE hvk = LoadLibraryA("vulkan-1.dll");
    if (!hvk) return;
    pfn_vkCreateInstance create_inst = (pfn_vkCreateInstance)GetProcAddress(hvk, "vkCreateInstance");
    pfn_vkDestroyInstance destroy_inst = (pfn_vkDestroyInstance)GetProcAddress(hvk, "vkDestroyInstance");
    pfn_vkEnumeratePhysicalDevices enum_phys = (pfn_vkEnumeratePhysicalDevices)GetProcAddress(hvk, "vkEnumeratePhysicalDevices");
    pfn_vkCreateDevice create_dev = (pfn_vkCreateDevice)GetProcAddress(hvk, "vkCreateDevice");
    pfn_vkDestroyDevice destroy_dev = (pfn_vkDestroyDevice)GetProcAddress(hvk, "vkDestroyDevice");
    pfn_vkCreateCommandPool create_pool = (pfn_vkCreateCommandPool)GetProcAddress(hvk, "vkCreateCommandPool");
    pfn_vkDestroyCommandPool destroy_pool = (pfn_vkDestroyCommandPool)GetProcAddress(hvk, "vkDestroyCommandPool");
    pfn_vkAllocateCommandBuffers alloc_cb = (pfn_vkAllocateCommandBuffers)GetProcAddress(hvk, "vkAllocateCommandBuffers");
    pfn_vkFreeCommandBuffers free_cb = (pfn_vkFreeCommandBuffers)GetProcAddress(hvk, "vkFreeCommandBuffers");
    pfn_vkBeginCommandBuffer begin_cb = (pfn_vkBeginCommandBuffer)GetProcAddress(hvk, "vkBeginCommandBuffer");
    pfn_vkEndCommandBuffer end_cb = (pfn_vkEndCommandBuffer)GetProcAddress(hvk, "vkEndCommandBuffer");
    if (!create_inst || !destroy_inst || !enum_phys || !create_dev || !destroy_dev ||
        !create_pool || !destroy_pool || !alloc_cb || !free_cb || !begin_cb || !end_cb) {
        FreeLibrary(hvk);
        return;
    }

    VkInstanceCreateInfo_t ici = { 1 /* VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO */, NULL, 0, NULL, 0, NULL, 0, NULL };
    VkInstance_t inst = NULL;
    if (create_inst(&ici, NULL, &inst) != 0 || !inst) {
        FreeLibrary(hvk);
        return;
    }
    uint32_t np = 0;
    if (enum_phys(inst, &np, NULL) != 0 || np == 0) {
        destroy_inst(inst, NULL);
        FreeLibrary(hvk);
        return;
    }
    VkPhysicalDevice_t pds[8] = {0};
    if (np > 8) np = 8;
    if (enum_phys(inst, &np, pds) != 0 || !pds[0]) {
        destroy_inst(inst, NULL);
        FreeLibrary(hvk);
        return;
    }
    float prio = 1.0f;
    VkDeviceQueueCreateInfo_t qci = { 2 /* VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO */, NULL, 0, 0, 1, &prio };
    VkDeviceCreateInfo_t dci = { 3 /* VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO */, NULL, 0, 1, &qci, 0, NULL, 0, NULL, NULL };
    VkDevice_t dev = NULL;
    if (create_dev(pds[0], &dci, NULL, &dev) != 0 || !dev) {
        destroy_inst(inst, NULL);
        FreeLibrary(hvk);
        return;
    }

    VkCbWorkerArg args[2];
    HANDLE workers[2];
    for (int i = 0; i < 2; i++) {
        memset(&args[i], 0, sizeof args[i]);
        args[i].dev = dev;
        args[i].create_pool = create_pool;
        args[i].destroy_pool = destroy_pool;
        args[i].alloc_cb = alloc_cb;
        args[i].free_cb = free_cb;
        args[i].begin_cb = begin_cb;
        args[i].end_cb = end_cb;
        workers[i] = CreateThread(NULL, 0, vk_cb_worker, &args[i], 0, NULL);
        CHECK(workers[i] != NULL, "vk_cb_worker %d CreateThread", i);
    }

    /* Rapidly suspend & resume workers while they contend on vk32_sec_cb_shards rwlocks */
    DWORD t0 = GetTickCount();
    while (WaitForMultipleObjects(2, workers, TRUE, 0) == WAIT_TIMEOUT) {
        if (GetTickCount() - t0 > 10000) {
            CHECK(0, "H47-DLK-01 Vulkan secondary CB workers deadlocked under SuspendThread");
            break;
        }
        for (int i = 0; i < 2; i++) {
            if (workers[i] && SuspendThread(workers[i]) != (DWORD)-1) {
                Sleep(0);
                ResumeThread(workers[i]);
            }
        }
        Sleep(1);
    }
    for (int i = 0; i < 2; i++) {
        if (workers[i]) {
            CHECK(WaitForSingleObject(workers[i], 5000) == WAIT_OBJECT_0, "vk_cb_worker %d finished", i);
            CloseHandle(workers[i]);
        }
        CHECK(args[i].failed == 0 && args[i].iters_done == 64, "vk_cb_worker %d failed=%ld iters=%ld",
              i, args[i].failed, args[i].iters_done);
    }

    destroy_dev(dev, NULL);
    destroy_inst(inst, NULL);
    FreeLibrary(hvk);
}

/* ================================================================ 3. H47-DLK-02 (debugapi ev_lock wake-1) */

static volatile LONG g_dbg_done_workers = 0;
static volatile LONG g_dbg_victim_stop = 0;

static DWORD WINAPI dbg_ods_worker(void *arg)
{
    int id = (int)(intptr_t)arg;
    char buf[32];
    snprintf(buf, sizeof buf, "h47-ev-%d", id);
    for (int i = 0; i < 30; i++) OutputDebugStringA(buf);
    InterlockedIncrement(&g_dbg_done_workers);
    return 0;
}

static DWORD WINAPI dbg_ods_victim(void *arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_dbg_victim_stop, 0, 0))
        OutputDebugStringA("h47-ev-victim");
    return 0;
}

static int run_dbg_child(void)
{
    HANDLE workers[4];
    for (int i = 0; i < 4; i++) {
        workers[i] = CreateThread(NULL, 0, dbg_ods_worker, (void *)(intptr_t)i, 0, NULL);
        if (!workers[i]) return 2;
    }

    /* Repeatedly suspend/resume workers & terminate short-lived ODS waiters while ev_lock is contended */
    for (int round = 0; round < 20; round++) {
        if (InterlockedCompareExchange(&g_dbg_done_workers, 0, 0) >= 4) break;
        for (int i = 0; i < 4; i++) {
            if (SuspendThread(workers[i]) != (DWORD)-1) {
                Sleep(1);
                ResumeThread(workers[i]);
            }
        }
        HANDLE vic = CreateThread(NULL, 0, dbg_ods_victim, NULL, 0, NULL);
        if (vic) {
            Sleep(1);
            TerminateThread(vic, 1);
            WaitForSingleObject(vic, 2000);
            CloseHandle(vic);
        }
    }
    InterlockedExchange(&g_dbg_victim_stop, 1);

    DWORD w = WaitForMultipleObjects(4, workers, TRUE, 10000);
    for (int i = 0; i < 4; i++) CloseHandle(workers[i]);
    return (w == WAIT_OBJECT_0 && InterlockedCompareExchange(&g_dbg_done_workers, 0, 0) == 4) ? 0 : 3;
}

static void test_h47_dlk02(void)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 32];
    DWORD n = GetModuleFileNameA(NULL, exe, sizeof exe);
    CHECK(n > 0 && n < sizeof exe, "GetModuleFileNameA");
    if (!n) return;
    snprintf(cmd, sizeof cmd, "\"%s\" --dbg-child", exe);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, DEBUG_ONLY_THIS_PROCESS, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess DEBUG_ONLY_THIS_PROCESS gle=%lu", GetLastError());
    if (!ok) return;

    int exited = 0, ods_count = 0;
    DWORD exit_code = 99;
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < 12000) {
        DEBUG_EVENT ev;
        if (!WaitForDebugEvent(&ev, 200)) continue;
        if (ev.dwDebugEventCode == OUTPUT_DEBUG_STRING_EVENT) ods_count++;
        if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
            exit_code = ev.u.ExitProcess.dwExitCode;
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
            exited = 1;
            break;
        }
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
    }
    if (!exited) TerminateProcess(pi.hProcess, 4);
    WaitForSingleObject(pi.hProcess, 3000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CHECK(exited && exit_code == 0 && ods_count >= 120,
          "H47-DLK-02 debug child exited=%d code=%lu ods=%d", exited, exit_code, ods_count);
}

/* ================================================================ 4. H47-DLK-03 (httpapi abandon_io_stop) */

typedef struct {
    HANDLE q;
    WCHAR url[64];
} HttpStopArg;

static DWORD WINAPI http_stop_thread(void *varg)
{
    HttpStopArg *a = (HttpStopArg *)varg;
    HttpRemoveUrl(a->q, a->url);
    CloseHandle(a->q);
    HttpTerminate(HTTP_INITIALIZE_SERVER, NULL);
    return 0;
}

static void test_h47_dlk03(void)
{
    HTTPAPI_VERSION v1 = HTTPAPI_VERSION_1;
    DWORD base_port = 41000 + (GetCurrentProcessId() % 10000);

    for (int round = 0; round < 12; round++) {
        ULONG r = HttpInitialize(v1, HTTP_INITIALIZE_SERVER, NULL);
        CHECK(r == NO_ERROR, "HttpInitialize round %d r=%lu", round, r);
        if (r != NO_ERROR) break;

        HANDLE q = NULL;
        r = HttpCreateHttpHandle(&q, 0);
        CHECK(r == NO_ERROR && q != NULL, "HttpCreateHttpHandle round %d r=%lu", round, r);
        if (r != NO_ERROR || !q) { HttpTerminate(HTTP_INITIALIZE_SERVER, NULL); break; }

        HttpStopArg arg;
        arg.q = q;
        swprintf(arg.url, 64, L"http://127.0.0.1:%lu/h47_%d/", (unsigned long)(base_port + round), round);
        r = HttpAddUrl(q, arg.url, NULL);
        if (r != NO_ERROR) {
            CloseHandle(q);
            HttpTerminate(HTTP_INITIALIZE_SERVER, NULL);
            continue;
        }

        /* Race TerminateThread against maybe_stop_io_thread_locked (at_end=true abandon_io_stop) */
        HANDLE th = CreateThread(NULL, 0, http_stop_thread, &arg, 0, NULL);
        CHECK(th != NULL, "http_stop_thread round %d", round);
        if (th) {
            if ((round & 1) == 0) Sleep(0);
            TerminateThread(th, 1);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "http_stop_thread terminated round %d", round);
            CloseHandle(th);
        }
        /* Clean up any server_init_count/queue left if TerminateThread fired before HttpRemoveUrl/HttpTerminate */
        HttpRemoveUrl(q, arg.url);
        CloseHandle(q);
        HttpTerminate(HTTP_INITIALIZE_SERVER, NULL);
    }

    /* Verify engine recovers cleanly after abandoned stops: reap_abandoned_io_stop_locked + fresh start/stop */
    ULONG r = HttpInitialize(v1, HTTP_INITIALIZE_SERVER, NULL);
    CHECK(r == NO_ERROR, "HttpInitialize recovery r=%lu", r);
    if (r == NO_ERROR) {
        HANDLE q = NULL;
        r = HttpCreateHttpHandle(&q, 0);
        CHECK(r == NO_ERROR && q != NULL, "HttpCreateHttpHandle recovery r=%lu", r);
        if (r == NO_ERROR && q) {
            WCHAR url[64];
            swprintf(url, 64, L"http://127.0.0.1:%lu/h47_ok/", (unsigned long)(base_port + 20));
            r = HttpAddUrl(q, url, NULL);
            CHECK(r == NO_ERROR, "HttpAddUrl recovery r=%lu", r);
            if (r == NO_ERROR) HttpRemoveUrl(q, url);
            CloseHandle(q);
        }
        r = HttpTerminate(HTTP_INITIALIZE_SERVER, NULL);
        CHECK(r == NO_ERROR, "HttpTerminate recovery r=%lu", r);
    }
}

/* ================================================================ 5. H47-DLK-04 (schannel tls_scratch_wipe_retire) */

static jmp_buf g_av_jb;
static volatile LONG g_av_armed = 0;
static volatile DWORD g_av_code = 0;

static LONG CALLBACK av_veh(EXCEPTION_POINTERS *ep)
{
    if (InterlockedExchange(&g_av_armed, 0) == 1) {
        g_av_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_av_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct {
    CredHandle cc, sc;
    CtxtHandle c, s;
    SecPkgContext_StreamSizes z;
} TlsPair;

static PCCERT_CONTEXT make_self_signed(HCRYPTPROV *out_prov)
{
    static const WCHAR *kname = L"h47_sch_retire_key";
    HCRYPTPROV prov = 0;
    HCRYPTKEY key = 0;
    CryptAcquireContextW(&prov, kname, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    if (!CryptAcquireContextW(&prov, kname, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET) ||
        !CryptGenKey(prov, AT_KEYEXCHANGE, (2048u << 16) | CRYPT_EXPORTABLE, &key)) {
        if (prov) CryptReleaseContext(prov, 0);
        return NULL;
    }
    CryptDestroyKey(key);
    CRYPT_KEY_PROV_INFO info = { (WCHAR *)kname, (WCHAR *)MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, 0, 0, NULL, AT_KEYEXCHANGE };
    BYTE dn_buf[128];
    CERT_NAME_BLOB dn = { sizeof dn_buf, dn_buf };
    if (!CertStrToNameW(X509_ASN_ENCODING, L"CN=h47.local", CERT_X500_NAME_STR, NULL, dn_buf, &dn.cbData, NULL)) {
        CryptReleaseContext(prov, 0);
        return NULL;
    }
    *out_prov = prov;
    return CertCreateSelfSignCertificate(prov, &dn, 0, &info, NULL, NULL, NULL, NULL);
}

static BOOL tls_connect(TlsPair *p, PCCERT_CONTEXT cert)
{
    TimeStamp ttl;
    memset(p, 0, sizeof *p);
    SCHANNEL_CRED cc4 = { .dwVersion = SCHANNEL_CRED_VERSION, .dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS,
                          .grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT };
    SCHANNEL_CRED sc4 = { .dwVersion = SCHANNEL_CRED_VERSION, .cCreds = 1, .paCred = &cert,
                          .grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER };
    if (AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &cc4, NULL, NULL, &p->cc, &ttl) != SEC_E_OK)
        return FALSE;
    if (AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &sc4, NULL, NULL, &p->sc, &ttl) != SEC_E_OK) {
        FreeCredentialsHandle(&p->cc);
        return FALSE;
    }
    BYTE a[16384], b[16384];
    ULONG al = 0, bl = 0, cattr = 0, sattr = 0;
    SECURITY_STATUS cst = SEC_I_CONTINUE_NEEDED, sst = SEC_I_CONTINUE_NEEDED;
    BOOL hs = FALSE;
    for (int step = 0; step < 12 && (cst != SEC_E_OK || sst != SEC_E_OK); step++) {
        if (cst != SEC_E_OK) {
            SecBuffer in[2] = { { bl, SECBUFFER_TOKEN, b }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBuffer out = { sizeof a, SECBUFFER_TOKEN, a };
            SecBufferDesc di = { SECBUFFER_VERSION, 2, in }, dn = { SECBUFFER_VERSION, 1, &out };
            cst = InitializeSecurityContextW(&p->cc, step ? &p->c : NULL, (WCHAR *)L"h47.local", ISC_REQ_STREAM, 0, 0,
                                             step ? &di : NULL, 0, &p->c, &dn, &cattr, &ttl);
            if (FAILED(cst)) return FALSE;
            bl = 0; al = out.cbBuffer;
        }
        if (sst != SEC_E_OK) {
            SecBuffer in[2] = { { al, SECBUFFER_TOKEN, a }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBuffer out = { sizeof b, SECBUFFER_TOKEN, b };
            SecBufferDesc di = { SECBUFFER_VERSION, 2, in }, dn = { SECBUFFER_VERSION, 1, &out };
            sst = AcceptSecurityContext(&p->sc, hs ? &p->s : NULL, &di, ASC_REQ_STREAM, 0, &p->s, &dn, &sattr, &ttl);
            if (FAILED(sst)) return FALSE;
            hs = TRUE; bl = out.cbBuffer;
        }
    }
    if (cst != SEC_E_OK || sst != SEC_E_OK) return FALSE;
    return QueryContextAttributesW(&p->c, SECPKG_ATTR_STREAM_SIZES, &p->z) == SEC_E_OK;
}

static void tls_close(TlsPair *p)
{
    DeleteSecurityContext(&p->c);
    DeleteSecurityContext(&p->s);
    FreeCredentialsHandle(&p->cc);
    FreeCredentialsHandle(&p->sc);
}

static BOOL tls_roundtrip(TlsPair *p, const char *msg)
{
    ULONG len = (ULONG)strlen(msg);
    BYTE wire[4096];
    memcpy(wire + p->z.cbHeader, msg, len);
    SecBuffer eb[4] = {
        { p->z.cbHeader, SECBUFFER_STREAM_HEADER, wire },
        { len, SECBUFFER_DATA, wire + p->z.cbHeader },
        { p->z.cbTrailer, SECBUFFER_STREAM_TRAILER, wire + p->z.cbHeader + len },
        { 0, SECBUFFER_EMPTY, NULL }
    };
    SecBufferDesc ed = { SECBUFFER_VERSION, 4, eb };
    if (EncryptMessage(&p->c, 0, &ed, 0) != SEC_E_OK) return FALSE;
    ULONG wlen = eb[0].cbBuffer + eb[1].cbBuffer + eb[2].cbBuffer;
    SecBuffer db[4] = {
        { wlen, SECBUFFER_DATA, wire },
        { 0, SECBUFFER_EMPTY, NULL },
        { 0, SECBUFFER_EMPTY, NULL },
        { 0, SECBUFFER_EMPTY, NULL }
    };
    SecBufferDesc dd = { SECBUFFER_VERSION, 4, db };
    if (DecryptMessage(&p->s, &dd, 0, NULL) != SEC_E_OK) return FALSE;
    return db[1].BufferType == SECBUFFER_DATA && db[1].cbBuffer == len && memcmp(db[1].pvBuffer, msg, len) == 0;
}

typedef struct {
    TlsPair *p;
    volatile LONG stop;
} TlsTermArg;

static DWORD WINAPI tls_enc_loop_thread(void *varg)
{
    TlsTermArg *a = (TlsTermArg *)varg;
    BYTE wire[4096];
    memset(wire, 0x42, sizeof wire);
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        SecBuffer eb[4] = {
            { a->p->z.cbHeader, SECBUFFER_STREAM_HEADER, wire },
            { 1024, SECBUFFER_DATA, wire + a->p->z.cbHeader },
            { a->p->z.cbTrailer, SECBUFFER_STREAM_TRAILER, wire + a->p->z.cbHeader + 1024 },
            { 0, SECBUFFER_EMPTY, NULL }
        };
        SecBufferDesc ed = { SECBUFFER_VERSION, 4, eb };
        EncryptMessage(&a->p->c, 0, &ed, 0);
    }
    return 0;
}

static void test_h47_dlk04(void)
{
    HCRYPTPROV prov = 0;
    PCCERT_CONTEXT cert = make_self_signed(&prov);
    CHECK(cert != NULL, "make_self_signed");
    if (!cert) return;

    TlsPair tp;
    BOOL ok = tls_connect(&tp, cert);
    CHECK(ok, "tls_connect");
    if (ok) {
        BYTE wire[8192];
        PVOID veh = AddVectoredExceptionHandler(1, av_veh);

        /* 5a. 32 repeated SEH AV unwinds in EncryptMessage -> tls_scratch_wipe_retire + drain */
        int enc_avs = 0;
        for (int i = 0; i < 32; i++) {
            SecBuffer eb[4] = {
                { tp.z.cbHeader, SECBUFFER_STREAM_HEADER, wire },
                { 2048, SECBUFFER_DATA, NULL },
                { tp.z.cbTrailer, SECBUFFER_STREAM_TRAILER, wire + tp.z.cbHeader + 2048 },
                { 0, SECBUFFER_EMPTY, NULL }
            };
            SecBufferDesc ed = { SECBUFFER_VERSION, 4, eb };
            g_av_code = 0;
            InterlockedExchange(&g_av_armed, 1);
            if (setjmp(g_av_jb) == 0) {
                EncryptMessage(&tp.c, 0, &ed, 0);
                InterlockedExchange(&g_av_armed, 0);
            } else if (g_av_code == STATUS_ACCESS_VIOLATION) {
                enc_avs++;
            }
        }
        CHECK(enc_avs == 32, "EncryptMessage SEH AV retire count=%d", enc_avs);

        /* 5b. 16 repeated SEH AV unwinds in DecryptMessage (PAGE_READONLY record) -> retire + drain */
        const char *payload = "H47-DLK-04-RO-DECRYPT-CHECK";
        ULONG plen = (ULONG)strlen(payload);
        memcpy(wire + tp.z.cbHeader, payload, plen);
        SecBuffer eb[4] = {
            { tp.z.cbHeader, SECBUFFER_STREAM_HEADER, wire },
            { plen, SECBUFFER_DATA, wire + tp.z.cbHeader },
            { tp.z.cbTrailer, SECBUFFER_STREAM_TRAILER, wire + tp.z.cbHeader + plen },
            { 0, SECBUFFER_EMPTY, NULL }
        };
        SecBufferDesc ed = { SECBUFFER_VERSION, 4, eb };
        CHECK(EncryptMessage(&tp.c, 0, &ed, 0) == SEC_E_OK, "EncryptMessage for RO decrypt");
        ULONG wlen = eb[0].cbBuffer + eb[1].cbBuffer + eb[2].cbBuffer;
        BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ro != NULL, "VirtualAlloc RO");
        if (ro) {
            memcpy(ro, wire, wlen);
            DWORD oldp = 0;
            VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
            int dec_avs = 0;
            for (int i = 0; i < 16; i++) {
                SecBuffer db[4] = {
                    { wlen, SECBUFFER_DATA, ro },
                    { 0, SECBUFFER_EMPTY, NULL },
                    { 0, SECBUFFER_EMPTY, NULL },
                    { 0, SECBUFFER_EMPTY, NULL }
                };
                SecBufferDesc dd = { SECBUFFER_VERSION, 4, db };
                g_av_code = 0;
                InterlockedExchange(&g_av_armed, 1);
                if (setjmp(g_av_jb) == 0) {
                    DecryptMessage(&tp.s, &dd, 0, NULL);
                    InterlockedExchange(&g_av_armed, 0);
                } else if (g_av_code == STATUS_ACCESS_VIOLATION) {
                    dec_avs++;
                }
            }
            CHECK(dec_avs == 16, "DecryptMessage SEH AV retire count=%d", dec_avs);
            VirtualFree(ro, 0, MEM_RELEASE);
        }
        if (veh) RemoveVectoredExceptionHandler(veh);

        /* Record was not consumed: decrypting writable copy succeeds and drains retired scratch */
        SecBuffer db2[4] = {
            { wlen, SECBUFFER_DATA, wire },
            { 0, SECBUFFER_EMPTY, NULL },
            { 0, SECBUFFER_EMPTY, NULL },
            { 0, SECBUFFER_EMPTY, NULL }
        };
        SecBufferDesc dd2 = { SECBUFFER_VERSION, 4, db2 };
        CHECK(DecryptMessage(&tp.s, &dd2, 0, NULL) == SEC_E_OK &&
              db2[1].cbBuffer == plen && memcmp(db2[1].pvBuffer, payload, plen) == 0,
              "DecryptMessage after SEH retires");
        CHECK(tls_roundtrip(&tp, "H47-DLK-04-AFTER-SEH"), "tls_roundtrip after SEH retires");
        tls_close(&tp);
    }

    /* 5c. TerminateThread during EncryptMessage (at_end=true tls_scratch_wipe_retire) + recovery on fresh pair */
    for (int r = 0; r < 8; r++) {
        TlsPair t2;
        if (!tls_connect(&t2, cert)) { CHECK(0, "tls_connect term round %d", r); break; }
        TlsTermArg ta = { &t2, 0 };
        HANDLE th = CreateThread(NULL, 0, tls_enc_loop_thread, &ta, 0, NULL);
        CHECK(th != NULL, "tls_enc_loop_thread round %d", r);
        if (th) {
            Sleep(2);
            TerminateThread(th, 1);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "tls_enc_loop_thread terminated round %d", r);
            CloseHandle(th);
        }
        tls_close(&t2);
    }

    /* Final clean TLS round-trip verifying retired list drains with zero corruption */
    {
        TlsPair t3;
        BOOL ok3 = tls_connect(&t3, cert);
        CHECK(ok3 && tls_roundtrip(&t3, "H47-DLK-04-FINAL-OK"), "final TLS round-trip after TerminateThread");
        if (ok3) tls_close(&t3);
    }

    CertFreeCertificateContext(cert);
    if (prov) {
        CryptReleaseContext(prov, 0);
        CryptAcquireContextW(&prov, L"h47_sch_retire_key", MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--dbg-child") == 0) return run_dbg_child();

    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);

    test_h47_av01();
    test_h47_dlk01();
    test_h47_dlk02();
    test_h47_dlk03();
    test_h47_dlk04();

    WSACleanup();
    if (g_fail) {
        fprintf(stderr, "TEST_H47_P0_AV_DLK_REG_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H47_P0_AV_DLK_REG_1440 OK\n");
    return 0;
}

/*
 * Regression test for Phase 2 Wave 2F (i386 BUG-P0 Cluster B+E: GDI/WOW64 PEB64
 * GdiSharedHandleTable, Vulkan i386 non-LAA HOST_VISIBLE heap clamp + vkMapMemory/
 * vkDestroyDevice lifecycle, and Direct2D shared internal D3D11 device + cross-factory
 * isolation + concurrent render-target stress).
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <wincodec.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int failures = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

/* ---- 1. GDI Shared Handle Table in PEB64 (x64 & WOW64 i386) ---- */

typedef struct {
    uint64_t Object;
    uint16_t ProcessId;
    uint16_t LockCount;
    uint16_t Unique;
    uint8_t  Type;
    uint8_t  Flags;
    uint64_t UserPointer;
} GDI_HANDLE_ENTRY_64;

static const GDI_HANDLE_ENTRY_64 *get_peb64_gdi_table(const void **peb32_table_out)
{
    if (peb32_table_out) *peb32_table_out = NULL;
#ifdef _WIN64
    uint8_t *peb = NULL;
    __asm__("movq %%gs:0x60, %0" : "=r"(peb));
    if (!peb) return NULL;
    return *(const GDI_HANDLE_ENTRY_64 *const *)(peb + 0x0F8);
#else
    uint32_t teb64_addr = 0, peb32_addr = 0;
    __asm__("movl %%fs:0xF70, %0" : "=r"(teb64_addr)); /* TEB32->GdiBatchCount == TEB64 on WOW64 */
    __asm__("movl %%fs:0x30, %0" : "=r"(peb32_addr));
    if (peb32_addr && peb32_table_out)
        *peb32_table_out = *(const void *const *)(uintptr_t)(peb32_addr + 0x094);
    if (!teb64_addr) return NULL;
    uint64_t peb64_addr = *(const uint64_t *)(uintptr_t)(teb64_addr + 0x60);
    if (!peb64_addr || peb64_addr > 0xFFFFFFFFull) return NULL;
    uint64_t tbl = *(const uint64_t *)(uintptr_t)(uint32_t)(peb64_addr + 0x0F8);
    if (!tbl || tbl > 0xFFFFFFFFull) return NULL;
    return (const GDI_HANDLE_ENTRY_64 *)(uintptr_t)(uint32_t)tbl;
#endif
}

static void test_gdi_shared_table_peb64(void)
{
    const void *peb32_tbl = NULL;
    const GDI_HANDLE_ENTRY_64 *tbl = get_peb64_gdi_table(&peb32_tbl);
    CHECK(tbl != NULL, "PEB64->GdiSharedHandleTable is NULL");
#ifndef _WIN64
    CHECK(peb32_tbl != NULL, "PEB32->GdiSharedHandleTable is NULL");
    CHECK((const void *)tbl == peb32_tbl, "PEB64 table %p != PEB32 table %p", (const void *)tbl, peb32_tbl);
#endif
    if (!tbl) return;

    DWORD pid = GetCurrentProcessId();

    HRGN hrgn = CreateRectRgn(10, 10, 20, 20);
    CHECK(hrgn != NULL, "CreateRectRgn failed");
    if (hrgn) {
        uint32_t h = (uint32_t)(uintptr_t)hrgn;
        const GDI_HANDLE_ENTRY_64 *e = &tbl[h & 0xFFFFu];
        CHECK(e->Unique == (uint16_t)(h >> 16), "region Unique=%#x expected %#x", e->Unique, (h >> 16));
        CHECK(e->Type == 0x04u, "region Type=%#x expected 0x04", e->Type);
        CHECK((e->Unique & 0x80u) == 0, "region StockFlag should be 0");
        CHECK(e->Object != 0, "region Object is 0");
        CHECK(e->ProcessId == (uint16_t)pid, "region ProcessId=%u expected %u", e->ProcessId, (unsigned)(uint16_t)pid);
        CHECK(DeleteObject(hrgn), "DeleteObject(hrgn) failed");
        /* Win11 preserves region entry metadata until slot reuse */
        CHECK(e->Unique == (uint16_t)(h >> 16), "deleted region Unique changed: %#x", e->Unique);
        CHECK(e->Type == 0x04u, "deleted region Type=%#x expected 0x04", e->Type);
    }

    HBRUSH hbr = CreateSolidBrush(RGB(1, 2, 3));
    CHECK(hbr != NULL, "CreateSolidBrush failed");
    if (hbr) {
        uint32_t h = (uint32_t)(uintptr_t)hbr;
        const GDI_HANDLE_ENTRY_64 *e = &tbl[h & 0xFFFFu];
        CHECK(e->Unique == (uint16_t)(h >> 16), "brush Unique=%#x expected %#x", e->Unique, (h >> 16));
        CHECK(e->Type == 0x10u, "brush Type=%#x expected 0x10", e->Type);
        CHECK(e->ProcessId == (uint16_t)pid, "brush ProcessId=%u expected %u", e->ProcessId, (unsigned)(uint16_t)pid);
        CHECK(DeleteObject(hbr), "DeleteObject(hbr) failed");
        CHECK(e->Object == 0 && e->Unique == 0, "deleted brush entry not cleared");
    }

    HGDIOBJ sp = GetStockObject(WHITE_PEN);
    CHECK(sp != NULL, "GetStockObject(WHITE_PEN) failed");
    if (sp) {
        uint32_t h = (uint32_t)(uintptr_t)sp;
        const GDI_HANDLE_ENTRY_64 *e = &tbl[h & 0xFFFFu];
        CHECK(e->Unique == (uint16_t)(h >> 16), "stock pen Unique=%#x expected %#x", e->Unique, (h >> 16));
        CHECK((e->Unique & 0x80u) != 0, "stock pen StockFlag should be 1");
        CHECK(e->ProcessId == 0, "stock pen ProcessId=%u expected 0", e->ProcessId);
    }
}

/* ---- 2. Vulkan i386 non-LAA HOST_VISIBLE heap cap + map/destroy stress ---- */

typedef uint32_t VkFlags;
typedef uint64_t VkDeviceSize;
typedef int32_t VkResult;
typedef void *VkInstance;
typedef void *VkPhysicalDevice;
typedef void *VkDevice;
typedef uint64_t VkDeviceMemory;
typedef void (WINAPI *PFN_vkVoidFunction)(void);

typedef struct { uint32_t sType; const void *pNext; VkFlags flags; const void *pApp; uint32_t nl; const char *const *ppL; uint32_t ne; const char *const *ppE; } VkInstanceCreateInfo_;
typedef struct { VkFlags propertyFlags; uint32_t heapIndex; } VkMemoryType_;
typedef struct { VkDeviceSize size; VkFlags flags; } VkMemoryHeap_;
typedef struct { uint32_t memoryTypeCount; VkMemoryType_ memoryTypes[32]; uint32_t memoryHeapCount; VkMemoryHeap_ memoryHeaps[16]; } VkPhysicalDeviceMemoryProperties_;
typedef struct { uint32_t sType; void *pNext; VkPhysicalDeviceMemoryProperties_ memoryProperties; } VkPhysicalDeviceMemoryProperties2_;
typedef struct { uint32_t sType; void *pNext; VkDeviceSize heapBudget[16]; VkDeviceSize heapUsage[16]; } VkPhysicalDeviceMemoryBudgetPropertiesEXT_;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; uint32_t queueFamilyIndex; uint32_t queueCount; const float *pQueuePriorities; } VkDeviceQueueCreateInfo_;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; uint32_t queueCreateInfoCount; const VkDeviceQueueCreateInfo_ *pQueueCreateInfos; uint32_t nl; const char *const *ppL; uint32_t ne; const char *const *ppE; const void *pEnabledFeatures; } VkDeviceCreateInfo_;
typedef struct { uint32_t sType; const void *pNext; VkDeviceSize allocationSize; uint32_t memoryTypeIndex; } VkMemoryAllocateInfo_;

static void test_vulkan_i386_mem_props_and_devices(void)
{
    HMODULE vk = LoadLibraryA("vulkan-1.dll");
    CHECK(vk != NULL, "LoadLibraryA(vulkan-1.dll) gle=%lu", (unsigned long)GetLastError());
    if (!vk) return;
    typedef PFN_vkVoidFunction (WINAPI *pGipa)(VkInstance, const char *);
    typedef PFN_vkVoidFunction (WINAPI *pGdpa)(VkDevice, const char *);
    pGipa gipa = (pGipa)GetProcAddress(vk, "vkGetInstanceProcAddr");
    CHECK(gipa != NULL, "vkGetInstanceProcAddr missing");
    if (!gipa) { FreeLibrary(vk); return; }

    typedef VkResult (WINAPI *pCreateInst)(const VkInstanceCreateInfo_ *, const void *, VkInstance *);
    typedef void (WINAPI *pDestroyInst)(VkInstance, const void *);
    typedef VkResult (WINAPI *pEnumPD)(VkInstance, uint32_t *, VkPhysicalDevice *);
    typedef void (WINAPI *pGetMemProps)(VkPhysicalDevice, VkPhysicalDeviceMemoryProperties_ *);
    typedef void (WINAPI *pGetMemProps2)(VkPhysicalDevice, VkPhysicalDeviceMemoryProperties2_ *);
    typedef VkResult (WINAPI *pCreateDev)(VkPhysicalDevice, const VkDeviceCreateInfo_ *, const void *, VkDevice *);
    typedef void (WINAPI *pDestroyDev)(VkDevice, const void *);
    typedef VkResult (WINAPI *pAllocMem)(VkDevice, const VkMemoryAllocateInfo_ *, const void *, VkDeviceMemory *);
    typedef void (WINAPI *pFreeMem)(VkDevice, VkDeviceMemory, const void *);
    typedef VkResult (WINAPI *pMapMem)(VkDevice, VkDeviceMemory, VkDeviceSize, VkDeviceSize, VkFlags, void **);
    typedef void (WINAPI *pUnmapMem)(VkDevice, VkDeviceMemory);

    pCreateInst create_inst = (pCreateInst)gipa(NULL, "vkCreateInstance");
    CHECK(create_inst != NULL, "vkGetInstanceProcAddr(vkCreateInstance)");
    if (!create_inst) { FreeLibrary(vk); return; }
    VkInstanceCreateInfo_ ici;
    memset(&ici, 0, sizeof(ici));
    ici.sType = 1; /* VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO */
    VkInstance inst = NULL;
    if (create_inst(&ici, NULL, &inst) != 0 || !inst) { FreeLibrary(vk); return; }

    pDestroyInst destroy_inst = (pDestroyInst)gipa(inst, "vkDestroyInstance");
    pEnumPD enum_pd = (pEnumPD)gipa(inst, "vkEnumeratePhysicalDevices");
    pGetMemProps get_mp = (pGetMemProps)gipa(inst, "vkGetPhysicalDeviceMemoryProperties");
    pGetMemProps2 get_mp2 = (pGetMemProps2)gipa(inst, "vkGetPhysicalDeviceMemoryProperties2");
    pCreateDev create_dev = (pCreateDev)gipa(inst, "vkCreateDevice");
    pGdpa gdpa = (pGdpa)gipa(inst, "vkGetDeviceProcAddr");

    uint32_t npd = 0;
    VkPhysicalDevice pds[8] = {0};
    if (enum_pd && enum_pd(inst, &npd, NULL) == 0 && npd > 0) {
        if (npd > 8) npd = 8;
        if (enum_pd(inst, &npd, pds) == 0 && npd > 0) {
            VkPhysicalDevice pd = pds[0];
            VkPhysicalDeviceMemoryProperties_ mp;
            memset(&mp, 0, sizeof(mp));
            CHECK(get_mp != NULL, "vkGetPhysicalDeviceMemoryProperties missing");
            if (get_mp) get_mp(pd, &mp);
            CHECK(mp.memoryHeapCount > 0 && mp.memoryTypeCount > 0, "empty Vulkan memory properties");

            SYSTEM_INFO si;
            GetSystemInfo(&si);
            int non_laa_32 = (sizeof(void *) == 4) && ((uintptr_t)si.lpMaximumApplicationAddress < 0xFFFE0000u);

            uint32_t hv_type = UINT32_MAX;
            uint32_t hv_heaps = 0, dev_only_heaps = 0;
            for (uint32_t i = 0; i < mp.memoryTypeCount && i < 32; i++) {
                uint32_t hi = mp.memoryTypes[i].heapIndex;
                uint32_t pf = mp.memoryTypes[i].propertyFlags;
                if (pf & 0x2u /* VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT */) {
                    if (hv_type == UINT32_MAX) hv_type = i;
                    if (hi < 16) hv_heaps |= (1u << hi);
                } else if (pf & 0x1u /* VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT */) {
                    if (hi < 16) dev_only_heaps |= (1u << hi);
                }
            }
            uint32_t clamp_heaps = hv_heaps & ~dev_only_heaps;
            if (non_laa_32) {
                for (uint32_t h = 0; h < mp.memoryHeapCount && h < 16; h++) {
                    if (clamp_heaps & (1u << h)) {
                        CHECK(mp.memoryHeaps[h].size > 0 && mp.memoryHeaps[h].size <= (256ull << 20),
                              "non-LAA i386 HOST_VISIBLE heap %u size=%llu > 256 MiB",
                              h, (unsigned long long)mp.memoryHeaps[h].size);
                    }
                }
            }
            if (get_mp2) {
                VkPhysicalDeviceMemoryBudgetPropertiesEXT_ bp;
                VkPhysicalDeviceMemoryProperties2_ mp2;
                memset(&bp, 0, sizeof(bp));
                memset(&mp2, 0, sizeof(mp2));
                bp.sType = 1000237000u; /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MEMORY_BUDGET_PROPERTIES_EXT */
                mp2.sType = 1000059006u; /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MEMORY_PROPERTIES_2 */
                mp2.pNext = &bp;
                get_mp2(pd, &mp2);
                CHECK(mp2.memoryProperties.memoryHeapCount == mp.memoryHeapCount, "mp2 heap count mismatch");
                if (non_laa_32) {
                    for (uint32_t h = 0; h < mp2.memoryProperties.memoryHeapCount && h < 16; h++) {
                        if (clamp_heaps & (1u << h)) {
                            CHECK(mp2.memoryProperties.memoryHeaps[h].size <= (256ull << 20),
                                  "mp2 non-LAA i386 heap %u size=%llu > 256 MiB",
                                  h, (unsigned long long)mp2.memoryProperties.memoryHeaps[h].size);
                            CHECK(bp.heapBudget[h] <= (256ull << 20),
                                  "mp2 non-LAA i386 heapBudget %u=%llu > 256 MiB",
                                  h, (unsigned long long)bp.heapBudget[h]);
                            CHECK(bp.heapUsage[h] <= bp.heapBudget[h],
                                  "mp2 heapUsage > heapBudget");
                        }
                    }
                }
            }

            /* Create/map/unmap/destroy multiple VkDevices sequentially (exercises vkMapMemory wrapper + malloc_trim) */
            if (create_dev && gdpa && hv_type != UINT32_MAX) {
                float prio = 1.0f;
                VkDeviceQueueCreateInfo_ qci = { 2, NULL, 0, 0, 1, &prio };
                VkDeviceCreateInfo_ dci;
                memset(&dci, 0, sizeof(dci));
                dci.sType = 3;
                dci.queueCreateInfoCount = 1;
                dci.pQueueCreateInfos = &qci;

                for (int iter = 0; iter < 4; iter++) {
                    VkDevice dev = NULL;
                    VkResult vr = create_dev(pd, &dci, NULL, &dev);
                    CHECK(vr == 0 && dev != NULL, "vkCreateDevice iter %d failed: %d", iter, vr);
                    if (vr == 0 && dev) {
                        pAllocMem alloc_m = (pAllocMem)gdpa(dev, "vkAllocateMemory");
                        pFreeMem free_m = (pFreeMem)gdpa(dev, "vkFreeMemory");
                        pMapMem map_m = (pMapMem)gdpa(dev, "vkMapMemory");
                        pUnmapMem unmap_m = (pUnmapMem)gdpa(dev, "vkUnmapMemory");
                        pDestroyDev destroy_dev = (pDestroyDev)gdpa(dev, "vkDestroyDevice");
                        if (alloc_m && free_m && map_m && unmap_m) {
                            VkMemoryAllocateInfo_ mai = { 5, NULL, 65536, hv_type };
                            VkDeviceMemory mem = 0;
                            vr = alloc_m(dev, &mai, NULL, &mem);
                            CHECK(vr == 0 && mem != 0, "vkAllocateMemory iter %d failed: %d", iter, vr);
                            if (vr == 0 && mem) {
                                void *ptr = NULL;
                                vr = map_m(dev, mem, 0, 65536, 0, &ptr);
                                CHECK(vr == 0 && ptr != NULL && ptr != (void *)(intptr_t)-1,
                                      "vkMapMemory iter %d bad ptr=%p vr=%d", iter, ptr, vr);
                                if (vr == 0 && ptr && ptr != (void *)(intptr_t)-1) {
                                    memset(ptr, 0x5A, 4096);
                                    CHECK(((const uint8_t *)ptr)[0] == 0x5A && ((const uint8_t *)ptr)[4095] == 0x5A,
                                          "mapped memory write/read mismatch");
                                    unmap_m(dev, mem);
                                }
                                free_m(dev, mem, NULL);
                            }
                        }
                        if (destroy_dev) destroy_dev(dev, NULL);
                    }
                }
            }
        }
    }
    if (destroy_inst) destroy_inst(inst, NULL);
    FreeLibrary(vk);
}

/* ---- 3. Direct2D shared internal D3D11 device + cross-factory isolation + concurrent stress ---- */

typedef struct { uint32_t format; uint32_t alphaMode; } D2D1_PF;
typedef struct { uint32_t type; D2D1_PF pixelFormat; float dpiX, dpiY; uint32_t usage; uint32_t minLevel; } D2D1_RT_PROPS;
typedef struct { float r, g, b, a; } D2D1_COL;
typedef struct { uint32_t width, height; } D2D1_SZ_U;
typedef struct { D2D1_PF pixelFormat; float dpiX, dpiY; } D2D1_BMP_PROPS;

typedef struct { HWND hwnd; D2D1_SZ_U pixelSize; uint32_t presentOptions; } D2D1_HWND_RT_PROPS;
static const GUID IID_ID2D1Factory_ = { 0x06152247, 0x6f50, 0x465a, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } };
static const HRESULT D2DERR_WRONG_FACTORY_ = (HRESULT)0x88990012;

typedef HRESULT (WINAPI *pD2D1CreateFactory)(uint32_t, const GUID *, const void *, void **);

static HRESULT d2d_create_hwnd_rt(void *factory, const D2D1_RT_PROPS *props, const D2D1_HWND_RT_PROPS *hprops, void **out_rt)
{
    void **vt = *(void ***)factory;
    typedef HRESULT (WINAPI *fn_t)(void *, const D2D1_RT_PROPS *, const D2D1_HWND_RT_PROPS *, void **);
    /* ID2D1Factory::CreateHwndRenderTarget is vtable slot 14 */
    return ((fn_t)vt[14])(factory, props, hprops, out_rt);
}
static HRESULT d2d_create_wic_rt(void *factory, IWICBitmap *wb, const D2D1_RT_PROPS *props, void **out_rt)
{
    void **vt = *(void ***)factory;
    typedef HRESULT (WINAPI *fn_t)(void *, void *, const D2D1_RT_PROPS *, void **);
    /* ID2D1Factory::CreateWicBitmapRenderTarget is vtable slot 13 */
    return ((fn_t)vt[13])(factory, wb, props, out_rt);
}
static HRESULT d2d_rt_create_bitmap(void *rt, D2D1_SZ_U sz, const void *src, uint32_t pitch, const D2D1_BMP_PROPS *bp, void **out_bmp)
{
    void **vt = *(void ***)rt;
    typedef HRESULT (WINAPI *fn_t)(void *, D2D1_SZ_U, const void *, uint32_t, const D2D1_BMP_PROPS *, void **);
    /* ID2D1RenderTarget::CreateBitmap is vtable slot 4 */
    return ((fn_t)vt[4])(rt, sz, src, pitch, bp, out_bmp);
}
static void d2d_rt_begin(void *rt)
{
    void **vt = *(void ***)rt;
    typedef void (WINAPI *fn_t)(void *);
    /* ID2D1RenderTarget::BeginDraw is vtable slot 48 */
    ((fn_t)vt[48])(rt);
}
static void d2d_rt_clear(void *rt, const D2D1_COL *col)
{
    void **vt = *(void ***)rt;
    typedef void (WINAPI *fn_t)(void *, const D2D1_COL *);
    /* ID2D1RenderTarget::Clear is vtable slot 47 */
    ((fn_t)vt[47])(rt, col);
}
static HRESULT d2d_rt_end(void *rt)
{
    void **vt = *(void ***)rt;
    typedef HRESULT (WINAPI *fn_t)(void *, uint64_t *, uint64_t *);
    /* ID2D1RenderTarget::EndDraw is vtable slot 49 */
    return ((fn_t)vt[49])(rt, NULL, NULL);
}
static HRESULT d2d_bmp_copy_from_bmp(void *dst, void *src)
{
    void **vt = *(void ***)dst;
    typedef HRESULT (WINAPI *fn_t)(void *, const void *, void *, const void *);
    /* ID2D1Bitmap::CopyFromBitmap is vtable slot 8 */
    return ((fn_t)vt[8])(dst, NULL, src, NULL);
}
static HRESULT d2d_bmp_copy_from_memory(void *dst, const void *src, uint32_t pitch)
{
    void **vt = *(void ***)dst;
    typedef HRESULT (WINAPI *fn_t)(void *, const void *, const void *, uint32_t);
    /* ID2D1Bitmap::CopyFromMemory is vtable slot 10 */
    return ((fn_t)vt[10])(dst, NULL, src, pitch);
}
static ULONG com_release(void *p)
{
    if (!p) return 0;
    void **vt = *(void ***)p;
    typedef ULONG (WINAPI *fn_t)(void *);
    return ((fn_t)vt[2])(p);
}

typedef struct {
    pD2D1CreateFactory create_factory;
    int tidx;
    int err;
} D2DWorkerArg;

static DWORD WINAPI d2d_concurrent_worker(void *param)
{
    D2DWorkerArg *arg = (D2DWorkerArg *)param;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IWICImagingFactory *wic = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&wic);
    if (FAILED(hr) || !wic) { arg->err = 1; CoUninitialize(); return 1; }

    D2D1_RT_PROPS rtp = { 0, { 87 /* B8G8R8A8_UNORM */, 1 /* PREMULTIPLIED */ }, 96.0f, 96.0f, 0, 0 };
    for (int iter = 0; iter < 3; iter++) {
        void *fac = NULL, *rt = NULL;
        IWICBitmap *wb = NULL;
        hr = arg->create_factory(1 /* MULTI_THREADED */, &IID_ID2D1Factory_, NULL, &fac);
        if (FAILED(hr) || !fac) { arg->err = 2; break; }
        hr = IWICImagingFactory_CreateBitmap(wic, 16, 16, &GUID_WICPixelFormat32bppPBGRA, WICBitmapCacheOnDemand, &wb);
        if (FAILED(hr) || !wb) { com_release(fac); arg->err = 3; break; }
        hr = d2d_create_wic_rt(fac, wb, &rtp, &rt);
        if (FAILED(hr) || !rt) { IWICBitmap_Release(wb); com_release(fac); arg->err = 4; break; }

        float v = (arg->tidx & 1) ? 1.0f : 0.0f;
        D2D1_COL col = { v, 0.0f, 1.0f - v, 1.0f };
        d2d_rt_begin(rt);
        d2d_rt_clear(rt, &col);
        hr = d2d_rt_end(rt);
        if (FAILED(hr)) { arg->err = 5; }
        else {
            uint32_t px[16 * 16] = {0};
            WICRect rc = { 0, 0, 16, 16 };
            hr = IWICBitmap_CopyPixels(wb, &rc, 16 * 4, sizeof(px), (BYTE *)px);
            uint32_t want = (arg->tidx & 1) ? 0xFFFF0000u : 0xFF0000FFu;
            if (FAILED(hr) || px[0] != want || px[255] != want) arg->err = 6;
        }
        com_release(rt);
        IWICBitmap_Release(wb);
        /* Also exercise concurrent CreateHwndRenderTarget + EndDraw (IDXGISwapChain::Present) on the shared D3D11 device */
        HWND hw = CreateWindowExA(0, "STATIC", "d2d_mt", WS_POPUP, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
        if (hw) {
            D2D1_HWND_RT_PROPS hrtp = { hw, { 32, 32 }, 0 };
            void *hrt = NULL;
            hr = d2d_create_hwnd_rt(fac, &rtp, &hrtp, &hrt);
            if (SUCCEEDED(hr) && hrt) {
                d2d_rt_begin(hrt);
                d2d_rt_clear(hrt, &col);
                if (FAILED(d2d_rt_end(hrt))) arg->err = 8;
                com_release(hrt);
            } else {
                arg->err = 9;
            }
            DestroyWindow(hw);
        }
        if (com_release(fac) != 0) arg->err = 7;
        if (arg->err) break;
    }
    IWICImagingFactory_Release(wic);
    CoUninitialize();
    return (DWORD)arg->err;
}

static void test_d2d1_ro_readback_no_lock_leak(pD2D1CreateFactory create_factory);

static void test_d2d1_shared_internal_device(void)
{
    HMODULE d3d11 = LoadLibraryA("d3d11.dll");
    if (!d3d11) return; /* DXVK not staged in this standalone invocation */
    FreeLibrary(d3d11);

    HMODULE d2d1 = LoadLibraryA("d2d1.dll");
    CHECK(d2d1 != NULL, "LoadLibraryA(d2d1.dll) failed");
    if (!d2d1) return;
    pD2D1CreateFactory create_factory = (pD2D1CreateFactory)GetProcAddress(d2d1, "D2D1CreateFactory");
    CHECK(create_factory != NULL, "D2D1CreateFactory missing");
    if (!create_factory) { FreeLibrary(d2d1); return; }

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IWICImagingFactory *wic = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&wic);
    CHECK(SUCCEEDED(hr) && wic != NULL, "WICImagingFactory failed: %#lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && wic) {
        void *f1 = NULL, *f2 = NULL, *rt1 = NULL, *rt2 = NULL, *b1 = NULL, *b2 = NULL;
        IWICBitmap *wb1 = NULL, *wb2 = NULL;
        D2D1_RT_PROPS rtp = { 0, { 87, 1 }, 96.0f, 96.0f, 0, 0 };
        D2D1_BMP_PROPS bp = { { 87, 1 }, 96.0f, 96.0f };
        D2D1_SZ_U sz = { 8, 8 };

        CHECK(SUCCEEDED(create_factory(1, &IID_ID2D1Factory_, NULL, &f1)) && f1, "create f1 failed");
        CHECK(SUCCEEDED(create_factory(1, &IID_ID2D1Factory_, NULL, &f2)) && f2, "create f2 failed");
        CHECK(SUCCEEDED(IWICImagingFactory_CreateBitmap(wic, 8, 8, &GUID_WICPixelFormat32bppPBGRA, WICBitmapCacheOnDemand, &wb1)), "wb1");
        CHECK(SUCCEEDED(IWICImagingFactory_CreateBitmap(wic, 8, 8, &GUID_WICPixelFormat32bppPBGRA, WICBitmapCacheOnDemand, &wb2)), "wb2");
        if (f1 && f2 && wb1 && wb2) {
            CHECK(SUCCEEDED(d2d_create_wic_rt(f1, wb1, &rtp, &rt1)) && rt1, "rt1");
            CHECK(SUCCEEDED(d2d_create_wic_rt(f2, wb2, &rtp, &rt2)) && rt2, "rt2");
            if (rt1 && rt2) {
                CHECK(SUCCEEDED(d2d_rt_create_bitmap(rt1, sz, NULL, 0, &bp, &b1)) && b1, "b1");
                CHECK(SUCCEEDED(d2d_rt_create_bitmap(rt2, sz, NULL, 0, &bp, &b2)) && b2, "b2");
                if (b1 && b2) {
                    /* Even though f1 and f2 share the internal D3D11 device, cross-factory copy must fail with D2DERR_WRONG_FACTORY. */
                    HRESULT chr = d2d_bmp_copy_from_bmp(b1, b2);
                    CHECK(chr == D2DERR_WRONG_FACTORY_, "cross-factory CopyFromBitmap hr=%#lx expected %#lx",
                          (unsigned long)chr, (unsigned long)D2DERR_WRONG_FACTORY_);
                    /* Unreadable guest buffer in CopyFromMemory must fail cleanly without aborting or leaking OwnCtxLock */
                    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
                    if (noacc) {
                        HRESULT bhr = d2d_bmp_copy_from_memory(b1, noacc, 32);
                        CHECK(FAILED(bhr), "CopyFromMemory(PAGE_NOACCESS) unexpectedly succeeded");
                        VirtualFree(noacc, 0, MEM_RELEASE);
                    }
                    com_release(b1);
                    com_release(b2);
                }
                D2D1_COL c1 = { 0.0f, 1.0f, 0.0f, 1.0f }, c2 = { 1.0f, 0.0f, 1.0f, 1.0f };
                d2d_rt_begin(rt1); d2d_rt_clear(rt1, &c1); CHECK(SUCCEEDED(d2d_rt_end(rt1)), "rt1 end");
                d2d_rt_begin(rt2); d2d_rt_clear(rt2, &c2); CHECK(SUCCEEDED(d2d_rt_end(rt2)), "rt2 end");
                uint32_t px1[64] = {0}, px2[64] = {0};
                WICRect rc = { 0, 0, 8, 8 };
                CHECK(SUCCEEDED(IWICBitmap_CopyPixels(wb1, &rc, 32, sizeof(px1), (BYTE *)px1)), "copy1");
                CHECK(SUCCEEDED(IWICBitmap_CopyPixels(wb2, &rc, 32, sizeof(px2), (BYTE *)px2)), "copy2");
                CHECK(px1[0] == 0xFF00FF00u, "px1=%#x expected 0xFF00FF00", px1[0]);
                CHECK(px2[0] == 0xFFFF00FFu, "px2=%#x expected 0xFFFF00FF", px2[0]);
                com_release(rt1);
                com_release(rt2);
            }
        }
        if (wb1) IWICBitmap_Release(wb1);
        if (wb2) IWICBitmap_Release(wb2);
        if (f1) CHECK(com_release(f1) == 0, "f1 ref leak");
        if (f2) CHECK(com_release(f2) == 0, "f2 ref leak");
        IWICImagingFactory_Release(wic);

        /* Verify PAGE_READONLY WIC readback fails cleanly without aborting or leaking OwnCtxLock */
        test_d2d1_ro_readback_no_lock_leak(create_factory);

        /* Concurrent multi-factory stress on shared internal D3D11 device + OwnCtxLock */
        D2DWorkerArg args[4];
        HANDLE th[4] = {0};
        for (int i = 0; i < 4; i++) {
            args[i].create_factory = create_factory;
            args[i].tidx = i;
            args[i].err = 0;
            th[i] = CreateThread(NULL, 0, d2d_concurrent_worker, &args[i], 0, NULL);
            CHECK(th[i] != NULL, "CreateThread %d failed", i);
        }
        for (int i = 0; i < 4; i++) {
            if (th[i]) {
                WaitForSingleObject(th[i], 30000);
                CloseHandle(th[i]);
            }
            CHECK(args[i].err == 0, "d2d worker %d failed with err=%d", i, args[i].err);
        }
    }
    CoUninitialize();
    FreeLibrary(d2d1);
}

/* Custom IWICBitmapLock/IWICBitmap returning a PAGE_READONLY buffer so RT::readback
 * exercises guest unwritable-buffer handling without aborting or leaking OwnCtxLock. */
typedef struct {
    IWICBitmapLockVtbl *lpVtbl;
    LONG refs;
    BYTE *buf;
    UINT size;
    UINT stride;
} FakeWicLock;

static HRESULT WINAPI fwlock_qi(IWICBitmapLock *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IWICBitmapLock)) {
        *out = self;
        InterlockedIncrement(&((FakeWicLock *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fwlock_addref(IWICBitmapLock *self) { return (ULONG)InterlockedIncrement(&((FakeWicLock *)self)->refs); }
static ULONG WINAPI fwlock_release(IWICBitmapLock *self)
{
    ULONG r = (ULONG)InterlockedDecrement(&((FakeWicLock *)self)->refs);
    if (!r) HeapFree(GetProcessHeap(), 0, self);
    return r;
}
static HRESULT WINAPI fwlock_get_size(IWICBitmapLock *self, UINT *w, UINT *h) { (void)self; *w = 8; *h = 8; return S_OK; }
static HRESULT WINAPI fwlock_get_stride(IWICBitmapLock *self, UINT *s) { *s = ((FakeWicLock *)self)->stride; return S_OK; }
static HRESULT WINAPI fwlock_get_ptr(IWICBitmapLock *self, UINT *sz, BYTE **p)
{
    FakeWicLock *l = (FakeWicLock *)self;
    *sz = l->size;
    *p = l->buf;
    return S_OK;
}
static HRESULT WINAPI fwlock_get_pf(IWICBitmapLock *self, WICPixelFormatGUID *pf)
{
    (void)self;
    *pf = GUID_WICPixelFormat32bppPBGRA;
    return S_OK;
}
static IWICBitmapLockVtbl g_fwlock_vtbl = {
    fwlock_qi, fwlock_addref, fwlock_release,
    fwlock_get_size, fwlock_get_stride, fwlock_get_ptr, fwlock_get_pf
};

typedef struct {
    IWICBitmapVtbl *lpVtbl;
    LONG refs;
    BYTE *ro_buf;
} FakeWicBitmap;

static HRESULT WINAPI fwbmp_qi(IWICBitmap *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IWICBitmapSource) || IsEqualIID(riid, &IID_IWICBitmap)) {
        *out = self;
        InterlockedIncrement(&((FakeWicBitmap *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fwbmp_addref(IWICBitmap *self) { return (ULONG)InterlockedIncrement(&((FakeWicBitmap *)self)->refs); }
static ULONG WINAPI fwbmp_release(IWICBitmap *self)
{
    ULONG r = (ULONG)InterlockedDecrement(&((FakeWicBitmap *)self)->refs);
    if (!r) HeapFree(GetProcessHeap(), 0, self);
    return r;
}
static HRESULT WINAPI fwbmp_get_size(IWICBitmap *self, UINT *w, UINT *h) { (void)self; *w = 8; *h = 8; return S_OK; }
static HRESULT WINAPI fwbmp_get_pf(IWICBitmap *self, WICPixelFormatGUID *pf) { (void)self; *pf = GUID_WICPixelFormat32bppPBGRA; return S_OK; }
static HRESULT WINAPI fwbmp_get_res(IWICBitmap *self, double *dx, double *dy) { (void)self; *dx = 96.0; *dy = 96.0; return S_OK; }
static HRESULT WINAPI fwbmp_copy_pal(IWICBitmap *self, IWICPalette *p) { (void)self; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI fwbmp_copy_px(IWICBitmap *self, const WICRect *r, UINT s, UINT sz, BYTE *b) { (void)self; (void)r; (void)s; (void)sz; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI fwbmp_lock(IWICBitmap *self, const WICRect *r, DWORD flags, IWICBitmapLock **out)
{
    (void)r; (void)flags;
    FakeWicLock *l = (FakeWicLock *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*l));
    if (!l) return E_OUTOFMEMORY;
    l->lpVtbl = &g_fwlock_vtbl;
    l->refs = 1;
    l->buf = ((FakeWicBitmap *)self)->ro_buf;
    l->stride = 32;
    l->size = 256;
    *out = (IWICBitmapLock *)l;
    return S_OK;
}
static HRESULT WINAPI fwbmp_set_pal(IWICBitmap *self, IWICPalette *p) { (void)self; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI fwbmp_set_res(IWICBitmap *self, double dx, double dy) { (void)self; (void)dx; (void)dy; return S_OK; }
static IWICBitmapVtbl g_fwbmp_vtbl = {
    fwbmp_qi, fwbmp_addref, fwbmp_release,
    fwbmp_get_size, fwbmp_get_pf, fwbmp_get_res, fwbmp_copy_pal, fwbmp_copy_px,
    fwbmp_lock, fwbmp_set_pal, fwbmp_set_res
};

static void test_d2d1_ro_readback_no_lock_leak(pD2D1CreateFactory create_factory)
{
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!ro) return;
    memset(ro, 0x22, 4096);
    DWORD oldp = 0;
    VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);

    FakeWicBitmap *fwb = (FakeWicBitmap *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*fwb));
    if (fwb) {
        fwb->lpVtbl = &g_fwbmp_vtbl;
        fwb->refs = 1;
        fwb->ro_buf = ro;
        void *fac = NULL, *rt = NULL;
        D2D1_RT_PROPS rtp = { 0, { 87, 1 }, 96.0f, 96.0f, 0, 0 };
        if (SUCCEEDED(create_factory(1, &IID_ID2D1Factory_, NULL, &fac)) && fac) {
            if (SUCCEEDED(d2d_create_wic_rt(fac, (IWICBitmap *)fwb, &rtp, &rt)) && rt) {
                D2D1_COL col = { 1.0f, 0.5f, 0.0f, 1.0f };
                d2d_rt_begin(rt);
                d2d_rt_clear(rt, &col);
                /* EndDraw readback into PAGE_READONLY buffer must fail cleanly, never abort or leak OwnCtxLock */
                HRESULT ehr = d2d_rt_end(rt);
                CHECK(FAILED(ehr), "EndDraw into PAGE_READONLY WIC lock unexpectedly succeeded");
                com_release(rt);
            }
            CHECK(com_release(fac) == 0, "ro-readback factory ref leak");
        }
        IWICBitmap_Release((IWICBitmap *)fwb);
    }
    VirtualFree(ro, 0, MEM_RELEASE);
}

/* ---- 4. LP_NUM_THREADS auto-env inheritance / cleanup check ---- */

static int run_lp_env_child_check(const char *mode)
{
    char lp[64] = {0};
    DWORD n_lp = GetEnvironmentVariableA("LP_NUM_THREADS", lp, sizeof(lp));
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    int non_laa_32 = (sizeof(void *) == 4) && ((uintptr_t)si.lpMaximumApplicationAddress < 0xFFFE0000u);

    if (!strcmp(mode, "auto-inherit")) {
        if (non_laa_32) {
            if (n_lp == 0 || strcmp(lp, "2") != 0) {
                fprintf(stderr, "FAIL auto-inherit i386 non-LAA: lp='%s'\n", lp);
                return 10;
            }
        } else {
            /* x64 or 32-bit LAA must clear an auto-injected LP_NUM_THREADS=2 */
            if (n_lp != 0) {
                fprintf(stderr, "FAIL auto-inherit x64/LAA: lp='%s'\n", lp);
                return 11;
            }
        }
    } else if (!strcmp(mode, "user-override")) {
        /* User-supplied LP_NUM_THREADS=7 must be preserved on BOTH arches even if TITANIA_AUTO_LP_THREADS=2 was present */
        if (n_lp == 0 || strcmp(lp, "7") != 0) {
            fprintf(stderr, "FAIL user-override: lp='%s'\n", lp);
            return 12;
        }
    } else {
        return 13;
    }
    printf("TEST_P2_I386_GFX_D3DKMT_1440 LP_ENV OK\n");
    return 0;
}

static void test_lp_num_threads_default_state(void)
{
    char lp[64] = {0};
    DWORD n_lp = GetEnvironmentVariableA("LP_NUM_THREADS", lp, sizeof(lp));
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    int non_laa_32 = (sizeof(void *) == 4) && ((uintptr_t)si.lpMaximumApplicationAddress < 0xFFFE0000u);
    if (non_laa_32) {
        CHECK(n_lp > 0, "non-LAA i386 should have LP_NUM_THREADS set");
    }
}

int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "--check-lp-env"))
        return run_lp_env_child_check(argv[2]);
    test_gdi_shared_table_peb64();
    test_vulkan_i386_mem_props_and_devices();
    test_d2d1_shared_internal_device();
    test_lp_num_threads_default_state();
    if (failures) {
        fprintf(stderr, "TEST_P2_I386_GFX_D3DKMT_1440 FAILED (%d failures)\n", failures);
        return 1;
    }
    printf("TEST_P2_I386_GFX_D3DKMT_1440 OK\n");
    return 0;
}

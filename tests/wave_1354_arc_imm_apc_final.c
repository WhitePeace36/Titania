/* Wave 1354: ARC Raiders Log Fixes + IMM/Win32u/DDraw/FileEx-APC/Sync/IOCP Siblings (Win11 10.0.26100) */
#define VK_USE_PLATFORM_WIN32_KHR
#define VK_NO_PROTOTYPES
#include <winsock2.h>
#include <windows.h>
#include <vulkan/vulkan.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL line %d: " #cond " -- ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; } OA_;
typedef struct { union { NTSTATUS_ Status; void *Pointer; }; ULONG_PTR Information; } IOSB_;

static void init_us(US_ *u, const WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * 2);
    u->MaximumLength = (USHORT)((n + 1) * 2);
    u->Buffer = (WCHAR *)s;
}
static void init_oa(OA_ *oa, US_ *name, ULONG attrs)
{
    memset(oa, 0, sizeof(*oa));
    oa->Length = sizeof(*oa);
    oa->ObjectName = name;
    oa->Attributes = attrs;
}

/* ================================================================== 1 & 2. ARC-1 + ARC-3 */
typedef NTSTATUS_ (WINAPI *kmt_fn)(void *);
typedef struct { DWORD LowPart; LONG HighPart; } KMT_LUID_;
typedef struct { UINT hAdapter; KMT_LUID_ AdapterLuid; ULONG NumOfSources; BOOL bPrecisePresentRegionsPreferred; } KMT_ADAPTERINFO_;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO_ Adapters[16]; } KMT_ENUMADAPTERS_;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags; UINT hDevice;
    void *pCommandBuffer; UINT CommandBufferSize;
    void *pAllocationList; UINT AllocationListSize;
    void *pPatchLocationList; UINT PatchLocationListSize;
} KMT_CREATEDEVICE_;
typedef struct {
    UINT hAllocation;
    const void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT64 GpuVirtualAddress;
    ULONG_PTR Reserved[6];
} KMT_OPENALLOCATIONINFO2_;
typedef struct {
    UINT hDevice;
    HANDLE hNtHandle;
    UINT NumAllocations;
    KMT_OPENALLOCATIONINFO2_ *pOpenAllocationInfo2;
    UINT PrivateRuntimeDataSize;
    void *pPrivateRuntimeData;
    UINT ResourcePrivateDriverDataSize;
    void *pResourcePrivateDriverData;
    UINT TotalPrivateDriverDataBufferSize;
    void *pTotalPrivateDriverDataBuffer;
    UINT hResource;
    UINT hKeyedMutex;
    void *pKeyedMutexPrivateRuntimeData;
    UINT KeyedMutexPrivateRuntimeDataSize;
    UINT hSyncObject;
} KMT_OPENRESOURCEFROMNTHANDLE_;
typedef struct { UINT hDevice, hResource; const UINT *phAllocationList; UINT AllocationCount; UINT Flags; } KMT_DESTROYALLOCATION2_;
typedef struct { UINT hKeyedMutex; } KMT_DESTROYKM_;
typedef struct { UINT hSyncObject; } KMT_DESTROYSYNC_;

static int has_vk_ext(const VkExtensionProperties *exts, uint32_t count, const char *name)
{
    for (uint32_t i = 0; i < count; i++)
        if (!strcmp(exts[i].extensionName, name)) return 1;
    return 0;
}
static uint32_t pick_vk_mt(const VkPhysicalDeviceMemoryProperties *mp, uint32_t bits)
{
    for (uint32_t i = 0; i < mp->memoryTypeCount; i++)
        if ((bits & (1u << i)) && (mp->memoryTypes[i].propertyFlags & VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT))
            return i;
    for (uint32_t i = 0; i < mp->memoryTypeCount; i++)
        if (bits & (1u << i)) return i;
    return 0xFFFFFFFFu;
}

static void test_arc1_and_arc3(void)
{
    /* ARC-3a: WSAEventSelect trace budgeting sanity */
    HMODULE ws2 = LoadLibraryA("ws2_32.dll");
    CHECK(ws2 != NULL, "load ws2_32");
    if (ws2) {
        typedef int (WINAPI *pWSAStartup_t)(WORD, WSADATA *);
        typedef int (WINAPI *pWSACleanup_t)(void);
        typedef SOCKET (WINAPI *pSocket_t)(int, int, int);
        typedef int (WINAPI *pCloseSocket_t)(SOCKET);
        typedef HANDLE (WINAPI *pWSACreateEvent_t)(void);
        typedef BOOL (WINAPI *pWSACloseEvent_t)(HANDLE);
        typedef int (WINAPI *pWSAEventSelect_t)(SOCKET, HANDLE, LONG);
        pWSAStartup_t pStart = (pWSAStartup_t)(void *)GetProcAddress(ws2, "WSAStartup");
        pWSACleanup_t pClean = (pWSACleanup_t)(void *)GetProcAddress(ws2, "WSACleanup");
        pSocket_t pSock = (pSocket_t)(void *)GetProcAddress(ws2, "socket");
        pCloseSocket_t pClose = (pCloseSocket_t)(void *)GetProcAddress(ws2, "closesocket");
        pWSACreateEvent_t pEvNew = (pWSACreateEvent_t)(void *)GetProcAddress(ws2, "WSACreateEvent");
        pWSACloseEvent_t pEvDel = (pWSACloseEvent_t)(void *)GetProcAddress(ws2, "WSACloseEvent");
        pWSAEventSelect_t pSel = (pWSAEventSelect_t)(void *)GetProcAddress(ws2, "WSAEventSelect");
        WSADATA wsa;
        if (pStart && pStart(0x0202, &wsa) == 0) {
            SOCKET s = pSock(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            HANDLE ev = pEvNew();
            CHECK(s != INVALID_SOCKET && ev != NULL, "ws2 socket+event");
            if (s != INVALID_SOCKET && ev) {
                int ok = 1;
                for (int i = 0; i < 64; i++)
                    if (pSel(s, ev, FD_READ | FD_WRITE) != 0) { ok = 0; break; }
                CHECK(ok, "WSAEventSelect repeated calls");
                CHECK(pSel(s, NULL, 0) == 0, "WSAEventSelect cancel");
            }
            if (ev) pEvDel(ev);
            if (s != INVALID_SOCKET) pClose(s);
            if (pClean) pClean();
        }
    }

    /* ARC-1 + ARC-3b: Vulkan SurfacePresentModes2EXT hidden + keyed_mutex/sync bundling */
    HMODULE vk = LoadLibraryA("winevulkan.dll");
    if (!vk) vk = LoadLibraryA("vulkan-1.dll");
    if (!vk) { printf("  [skip] no vulkan dll\n"); return; }
    PFN_vkGetInstanceProcAddr gipa = (PFN_vkGetInstanceProcAddr)(void *)GetProcAddress(vk, "vkGetInstanceProcAddr");
    CHECK(gipa != NULL, "vkGetInstanceProcAddr");
    if (!gipa) return;

    /* ARC-3b: SurfacePresentModes2EXT must be filtered out */
    CHECK(gipa(NULL, "vkGetPhysicalDeviceSurfacePresentModes2EXT") == NULL,
          "global vkGetPhysicalDeviceSurfacePresentModes2EXT hidden");

    PFN_vkCreateInstance pCreateInst = (PFN_vkCreateInstance)(void *)gipa(NULL, "vkCreateInstance");
    if (!pCreateInst) return;
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "w1354", 1, "w1354", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 0, NULL };
    VkInstance inst = VK_NULL_HANDLE;
    if (pCreateInst(&ici, NULL, &inst) != VK_SUCCESS || !inst) {
        printf("  [skip] vkCreateInstance failed (no GPU ICD)\n");
        return;
    }
    CHECK(gipa(inst, "vkGetPhysicalDeviceSurfacePresentModes2EXT") == NULL,
          "inst vkGetPhysicalDeviceSurfacePresentModes2EXT hidden");

    PFN_vkDestroyInstance pDestroyInst = (PFN_vkDestroyInstance)(void *)gipa(inst, "vkDestroyInstance");
    PFN_vkEnumeratePhysicalDevices pEnumPD = (PFN_vkEnumeratePhysicalDevices)(void *)gipa(inst, "vkEnumeratePhysicalDevices");
    PFN_vkEnumerateDeviceExtensionProperties pEnumDExt = (PFN_vkEnumerateDeviceExtensionProperties)(void *)gipa(inst, "vkEnumerateDeviceExtensionProperties");
    PFN_vkGetPhysicalDeviceMemoryProperties pGetMP = (PFN_vkGetPhysicalDeviceMemoryProperties)(void *)gipa(inst, "vkGetPhysicalDeviceMemoryProperties");
    PFN_vkGetPhysicalDeviceQueueFamilyProperties pGetQFP = (PFN_vkGetPhysicalDeviceQueueFamilyProperties)(void *)gipa(inst, "vkGetPhysicalDeviceQueueFamilyProperties");
    PFN_vkCreateDevice pCreateDev = (PFN_vkCreateDevice)(void *)gipa(inst, "vkCreateDevice");
    PFN_vkDestroyDevice pDestroyDev = (PFN_vkDestroyDevice)(void *)gipa(inst, "vkDestroyDevice");
    PFN_vkGetDeviceProcAddr pGDPA = (PFN_vkGetDeviceProcAddr)(void *)gipa(inst, "vkGetDeviceProcAddr");
    PFN_vkCreateBuffer pCreateBuf = (PFN_vkCreateBuffer)(void *)gipa(inst, "vkCreateBuffer");
    PFN_vkDestroyBuffer pDestroyBuf = (PFN_vkDestroyBuffer)(void *)gipa(inst, "vkDestroyBuffer");
    PFN_vkGetBufferMemoryRequirements pGetBMR = (PFN_vkGetBufferMemoryRequirements)(void *)gipa(inst, "vkGetBufferMemoryRequirements");
    PFN_vkAllocateMemory pAllocMem = (PFN_vkAllocateMemory)(void *)gipa(inst, "vkAllocateMemory");
    PFN_vkFreeMemory pFreeMem = (PFN_vkFreeMemory)(void *)gipa(inst, "vkFreeMemory");

    uint32_t npd = 0;
    VkPhysicalDevice chosen = VK_NULL_HANDLE;
    if (pEnumPD(inst, &npd, NULL) == VK_SUCCESS && npd > 0) {
        VkPhysicalDevice *pds = (VkPhysicalDevice *)calloc(npd, sizeof(*pds));
        pEnumPD(inst, &npd, pds);
        for (uint32_t i = 0; i < npd; i++) {
            uint32_t ne = 0;
            if (pEnumDExt(pds[i], NULL, &ne, NULL) != VK_SUCCESS) continue;
            VkExtensionProperties *exts = (VkExtensionProperties *)calloc(ne + 1, sizeof(*exts));
            pEnumDExt(pds[i], NULL, &ne, exts);
            uint32_t qn = 0;
            pGetQFP(pds[i], &qn, NULL);
            if (qn > 0 && has_vk_ext(exts, ne, "VK_KHR_external_memory_win32") &&
                has_vk_ext(exts, ne, "VK_KHR_win32_keyed_mutex")) {
                chosen = pds[i];
                free(exts);
                break;
            }
            free(exts);
        }
        free(pds);
    }

    HMODULE gdi = LoadLibraryA("gdi32.dll");
    kmt_fn pKmtEnum = gdi ? (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTEnumAdapters") : NULL;
    kmt_fn pKmtCloseAd = gdi ? (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter") : NULL;
    kmt_fn pKmtCreateDev = gdi ? (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateDevice") : NULL;
    kmt_fn pKmtDestroyDev = gdi ? (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroyDevice") : NULL;
    kmt_fn pKmtOpenResNt = gdi ? (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTOpenResourceFromNtHandle") : NULL;
    kmt_fn pKmtDestroyAlloc2 = gdi ? (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroyAllocation2") : NULL;
    kmt_fn pKmtDestroyKm = gdi ? (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroyKeyedMutex") : NULL;
    kmt_fn pKmtDestroySync = gdi ? (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroySynchronizationObject") : NULL;

    if (chosen && pKmtEnum && pKmtCreateDev && pKmtOpenResNt && pKmtDestroyAlloc2) {
        KMT_ENUMADAPTERS_ ea; memset(&ea, 0, sizeof(ea));
        CHECK(pKmtEnum(&ea) == 0 && ea.NumAdapters >= 1, "D3DKMTEnumAdapters");
        UINT hAd = ea.Adapters[0].hAdapter;
        KMT_CREATEDEVICE_ kcd; memset(&kcd, 0, sizeof(kcd));
        kcd.hAdapter = hAd;
        CHECK(pKmtCreateDev(&kcd) == 0 && kcd.hDevice != 0, "D3DKMTCreateDevice");
        UINT hKmtDev = kcd.hDevice;

        VkPhysicalDeviceMemoryProperties mp;
        pGetMP(chosen, &mp);
        float prio = 1.0f;
        VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };

        /* 1a. Plain OPAQUE_WIN32 on device WITHOUT VK_KHR_win32_keyed_mutex (vkd3d-proton / ARC Raiders):
         * must NOT bundle keyed_mutex or sync object! */
        const char *exts_plain[] = { "VK_KHR_external_memory_win32" };
        VkDeviceCreateInfo dci_plain = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 1, exts_plain, NULL };
        VkDevice dev_plain = VK_NULL_HANDLE;
        CHECK(pCreateDev(chosen, &dci_plain, NULL, &dev_plain) == VK_SUCCESS, "vkCreateDevice plain");
        if (dev_plain) {
            PFN_vkGetMemoryWin32HandleKHR pGetH = (PFN_vkGetMemoryWin32HandleKHR)(void *)pGDPA(dev_plain, "vkGetMemoryWin32HandleKHR");
            VkExternalMemoryBufferCreateInfo emb = { VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO, NULL, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
            VkBufferCreateInfo bci = { VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, &emb, 0, 4096, VK_BUFFER_USAGE_TRANSFER_SRC_BIT, VK_SHARING_MODE_EXCLUSIVE, 0, NULL };
            VkBuffer buf = VK_NULL_HANDLE;
            CHECK(pCreateBuf(dev_plain, &bci, NULL, &buf) == VK_SUCCESS, "vkCreateBuffer plain");
            VkMemoryRequirements mr;
            pGetBMR(dev_plain, buf, &mr);
            uint32_t mt = pick_vk_mt(&mp, mr.memoryTypeBits);
            VkExportMemoryAllocateInfo exp = { VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, NULL, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
            VkMemoryAllocateInfo mai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &exp, mr.size, mt };
            VkDeviceMemory mem = VK_NULL_HANDLE;
            CHECK(pAllocMem(dev_plain, &mai, NULL, &mem) == VK_SUCCESS, "vkAllocateMemory plain");
            VkMemoryGetWin32HandleInfoKHR ghi = { VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL, mem, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
            HANDLE hNt = NULL;
            CHECK(pGetH && pGetH(dev_plain, &ghi, &hNt) == VK_SUCCESS && hNt != NULL, "vkGetMemoryWin32HandleKHR plain");
            if (hNt) {
                KMT_OPENALLOCATIONINFO2_ oai; memset(&oai, 0, sizeof(oai));
                KMT_OPENRESOURCEFROMNTHANDLE_ ornt; memset(&ornt, 0, sizeof(ornt));
                ornt.hDevice = hKmtDev;
                ornt.hNtHandle = hNt;
                ornt.NumAllocations = 1;
                ornt.pOpenAllocationInfo2 = &oai;
                CHECK(pKmtOpenResNt(&ornt) == 0 && ornt.hResource != 0, "OpenResourceFromNtHandle plain");
                CHECK(ornt.hKeyedMutex == 0 && ornt.hSyncObject == 0,
                      "ARC-1 plain OPAQUE_WIN32 must have NO bundled km=%u/sync=%u", ornt.hKeyedMutex, ornt.hSyncObject);
                KMT_DESTROYALLOCATION2_ da = { hKmtDev, ornt.hResource, NULL, 0, 0 };
                pKmtDestroyAlloc2(&da);
                CloseHandle(hNt);
            }
            pDestroyBuf(dev_plain, buf, NULL);
            pFreeMem(dev_plain, mem, NULL);
            pDestroyDev(dev_plain, NULL);
        }

        /* 1b & 1c. Device WITH VK_KHR_win32_keyed_mutex:
         * - D3D12_RESOURCE_BIT export must still have NO bundled km/sync
         * - OPAQUE_WIN32_BIT export MUST bundle km + sync */
        const char *exts_km[] = { "VK_KHR_external_memory_win32", "VK_KHR_win32_keyed_mutex" };
        VkDeviceCreateInfo dci_km = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 2, exts_km, NULL };
        VkDevice dev_km = VK_NULL_HANDLE;
        CHECK(pCreateDev(chosen, &dci_km, NULL, &dev_km) == VK_SUCCESS, "vkCreateDevice km");
        if (dev_km) {
            PFN_vkGetMemoryWin32HandleKHR pGetH = (PFN_vkGetMemoryWin32HandleKHR)(void *)pGDPA(dev_km, "vkGetMemoryWin32HandleKHR");
            VkExternalMemoryBufferCreateInfo emb = {
                VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO, NULL,
                VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT | VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D12_RESOURCE_BIT
            };
            VkBufferCreateInfo bci = { VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, &emb, 0, 4096, VK_BUFFER_USAGE_TRANSFER_SRC_BIT, VK_SHARING_MODE_EXCLUSIVE, 0, NULL };
            VkBuffer buf = VK_NULL_HANDLE;
            CHECK(pCreateBuf(dev_km, &bci, NULL, &buf) == VK_SUCCESS, "vkCreateBuffer km");
            VkMemoryRequirements mr;
            pGetBMR(dev_km, buf, &mr);
            uint32_t mt = pick_vk_mt(&mp, mr.memoryTypeBits);
            VkExportMemoryAllocateInfo exp = {
                VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, NULL,
                VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT | VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D12_RESOURCE_BIT
            };
            VkMemoryAllocateInfo mai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &exp, mr.size, mt };
            VkDeviceMemory mem = VK_NULL_HANDLE;
            CHECK(pAllocMem(dev_km, &mai, NULL, &mem) == VK_SUCCESS, "vkAllocateMemory km");

            /* D3D12_RESOURCE_BIT -> no bundled km/sync */
            VkMemoryGetWin32HandleInfoKHR ghi12 = { VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL, mem, VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D12_RESOURCE_BIT };
            HANDLE hD12 = NULL;
            CHECK(pGetH && pGetH(dev_km, &ghi12, &hD12) == VK_SUCCESS && hD12 != NULL, "vkGetMemoryWin32HandleKHR D3D12");
            if (hD12) {
                KMT_OPENALLOCATIONINFO2_ oai; memset(&oai, 0, sizeof(oai));
                KMT_OPENRESOURCEFROMNTHANDLE_ ornt; memset(&ornt, 0, sizeof(ornt));
                ornt.hDevice = hKmtDev; ornt.hNtHandle = hD12; ornt.NumAllocations = 1; ornt.pOpenAllocationInfo2 = &oai;
                CHECK(pKmtOpenResNt(&ornt) == 0 && ornt.hResource != 0, "OpenResourceFromNtHandle D3D12");
                CHECK(ornt.hKeyedMutex == 0 && ornt.hSyncObject == 0,
                      "ARC-1 D3D12_RESOURCE must have NO bundled km=%u/sync=%u", ornt.hKeyedMutex, ornt.hSyncObject);
                KMT_DESTROYALLOCATION2_ da = { hKmtDev, ornt.hResource, NULL, 0, 0 };
                pKmtDestroyAlloc2(&da);
                CloseHandle(hD12);
            }

            /* OPAQUE_WIN32_BIT on km device -> bundled km + sync */
            VkMemoryGetWin32HandleInfoKHR ghi_km = { VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL, mem, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
            HANDLE hKm = NULL;
            CHECK(pGetH && pGetH(dev_km, &ghi_km, &hKm) == VK_SUCCESS && hKm != NULL, "vkGetMemoryWin32HandleKHR km");
            if (hKm) {
                KMT_OPENALLOCATIONINFO2_ oai; memset(&oai, 0, sizeof(oai));
                KMT_OPENRESOURCEFROMNTHANDLE_ ornt; memset(&ornt, 0, sizeof(ornt));
                ornt.hDevice = hKmtDev; ornt.hNtHandle = hKm; ornt.NumAllocations = 1; ornt.pOpenAllocationInfo2 = &oai;
                CHECK(pKmtOpenResNt(&ornt) == 0 && ornt.hResource != 0, "OpenResourceFromNtHandle km");
                CHECK(ornt.hKeyedMutex != 0 && ornt.hSyncObject != 0,
                      "ARC-1 km device OPAQUE_WIN32 keeps bundled km=%u/sync=%u", ornt.hKeyedMutex, ornt.hSyncObject);
                KMT_DESTROYALLOCATION2_ da = { hKmtDev, ornt.hResource, NULL, 0, 0 };
                pKmtDestroyAlloc2(&da);
                if (ornt.hKeyedMutex && pKmtDestroyKm) { KMT_DESTROYKM_ dk = { ornt.hKeyedMutex }; pKmtDestroyKm(&dk); }
                if (ornt.hSyncObject && pKmtDestroySync) { KMT_DESTROYSYNC_ ds = { ornt.hSyncObject }; pKmtDestroySync(&ds); }
                CloseHandle(hKm);
            }
            pDestroyBuf(dev_km, buf, NULL);
            pFreeMem(dev_km, mem, NULL);
            pDestroyDev(dev_km, NULL);
        }

        pKmtDestroyDev(&hKmtDev);
        pKmtCloseAd(&hAd);
    }
    pDestroyInst(inst, NULL);
}

/* ================================================================== 3 & 4. REG2-4 + SIB5A-11 (IMM) */
typedef void * (WINAPI *pImmGetContext_t)(HWND);
typedef void * (WINAPI *pImmCreateContext_t)(void);
typedef BOOL   (WINAPI *pImmDestroyContext_t)(void *);
typedef void * (WINAPI *pImmLockIMC_t)(void *);
typedef BOOL   (WINAPI *pImmUnlockIMC_t)(void *);
typedef DWORD  (WINAPI *pImmGetIMCLockCount_t)(void *);
typedef void * (WINAPI *pImmLockClientImc_t)(void *);
typedef void   (WINAPI *pImmUnlockClientImc_t)(void *);
typedef BOOL   (WINAPI *pImmDisableIME_t)(DWORD);
typedef BOOL   (WINAPI *pImmDisableTSF_t)(DWORD);

static pImmGetContext_t pImmGetContext;
static pImmCreateContext_t pImmCreateContext;
static pImmDestroyContext_t pImmDestroyContext;
static pImmLockIMC_t pImmLockIMC;
static pImmUnlockIMC_t pImmUnlockIMC;
static pImmGetIMCLockCount_t pImmGetIMCLockCount;
static pImmLockClientImc_t pImmLockClientImc;
static pImmUnlockClientImc_t pImmUnlockClientImc;
static pImmDisableIME_t pImmDisableIME;
static pImmDisableTSF_t pImmDisableTSF;

struct imm_worker_out {
    void *unpinned_himc;
    void *pinned_himc;
    DWORD *pinned_ic_words;
    void *default_himc;
    DWORD *default_ic_words;
};

static DWORD WINAPI imm_exit_worker(void *arg)
{
    struct imm_worker_out *o = (struct imm_worker_out *)arg;
    HWND w = CreateWindowExW(0, L"STATIC", L"imm_w", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    o->unpinned_himc = pImmCreateContext();
    o->pinned_himc = pImmCreateContext();
    if (o->pinned_himc) {
        o->pinned_ic_words = (DWORD *)pImmLockIMC(o->pinned_himc);
        if (o->pinned_ic_words) o->pinned_ic_words[2] = 0x51B5A11u;
    }
    if (w && pImmGetContext) {
        o->default_himc = pImmGetContext(w);
        if (o->default_himc) {
            o->default_ic_words = (DWORD *)pImmLockIMC(o->default_himc);
            if (o->default_ic_words) o->default_ic_words[2] = 0x51B5A12u;
        }
    }
    if (pImmDisableIME) {
        pImmDisableIME(0);
        pImmDisableIME(0); /* dedup check */
    }
    if (pImmDisableTSF) pImmDisableTSF(0);
    if (w) DestroyWindow(w);
    return 0;
}

static void test_reg2_4_and_sib5a_11_imm(void)
{
    HMODULE imm = LoadLibraryA("imm32.dll");
    CHECK(imm != NULL, "load imm32");
    if (!imm) return;
    pImmGetContext       = (pImmGetContext_t)(void *)GetProcAddress(imm, "ImmGetContext");
    pImmCreateContext    = (pImmCreateContext_t)(void *)GetProcAddress(imm, "ImmCreateContext");
    pImmDestroyContext   = (pImmDestroyContext_t)(void *)GetProcAddress(imm, "ImmDestroyContext");
    pImmLockIMC          = (pImmLockIMC_t)(void *)GetProcAddress(imm, "ImmLockIMC");
    pImmUnlockIMC        = (pImmUnlockIMC_t)(void *)GetProcAddress(imm, "ImmUnlockIMC");
    pImmGetIMCLockCount  = (pImmGetIMCLockCount_t)(void *)GetProcAddress(imm, "ImmGetIMCLockCount");
    pImmLockClientImc    = (pImmLockClientImc_t)(void *)GetProcAddress(imm, "ImmLockClientImc");
    pImmUnlockClientImc  = (pImmUnlockClientImc_t)(void *)GetProcAddress(imm, "ImmUnlockClientImc");
    pImmDisableIME       = (pImmDisableIME_t)(void *)GetProcAddress(imm, "ImmDisableIME");
    pImmDisableTSF       = (pImmDisableTSF_t)(void *)GetProcAddress(imm, "ImmDisableTextFrameService");
    CHECK(pImmCreateContext && pImmDestroyContext && pImmLockIMC && pImmUnlockIMC && pImmGetIMCLockCount, "imm exports");

    /* Ensure default IME window exists on this thread so non-default ImmLockIMC succeeds */
    HWND hw = CreateWindowExW(0, L"STATIC", L"imm_main", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "imm main window");

    /* REG2-4a: ImmDestroyContext while locked twice via ImmLockIMC must pin IMC until both unlocks */
    void *c1 = pImmCreateContext();
    CHECK(c1 != NULL, "ImmCreateContext c1");
    DWORD *ic1 = (DWORD *)pImmLockIMC(c1);
    DWORD *ic2 = (DWORD *)pImmLockIMC(c1);
    CHECK(ic1 != NULL && ic1 == ic2, "ImmLockIMC x2");
    CHECK(pImmGetIMCLockCount(c1) == 2, "lock_count == 2");
    CHECK(pImmDestroyContext(c1) == TRUE, "ImmDestroyContext while locked");

    /* IMC storage must remain valid (no UAF!) while still locked */
    if (ic1) {
        ic1[2] = 0x1354AA01u;
        CHECK(ic1[2] == 0x1354AA01u, "locked INPUTCONTEXT still readable/writable after DestroyContext");
    }
    SetLastError(0);
    CHECK(pImmGetIMCLockCount(c1) == 0 && GetLastError() == ERROR_INVALID_HANDLE,
          "GetIMCLockCount after destroy fails INVALID_HANDLE");
    CHECK(pImmLockIMC(c1) == NULL, "re-locking destroyed IMC fails");

    /* First unlock: returns FALSE (ERROR_INVALID_HANDLE), lock_count 2 -> 1 (still pinned!) */
    SetLastError(0);
    CHECK(pImmUnlockIMC(c1) == FALSE && GetLastError() == ERROR_INVALID_HANDLE,
          "1st UnlockIMC on destroyed IMC returns FALSE INVALID_HANDLE");
    if (ic1) {
        ic1[2] = 0x1354AA02u;
        CHECK(ic1[2] == 0x1354AA02u, "locked INPUTCONTEXT still alive after 1st unlock");
    }
    /* Second unlock: returns FALSE (ERROR_INVALID_HANDLE), lock_count 1 -> 0, drops final pin & frees */
    SetLastError(0);
    CHECK(pImmUnlockIMC(c1) == FALSE && GetLastError() == ERROR_INVALID_HANDLE,
          "2nd UnlockIMC on destroyed IMC returns FALSE INVALID_HANDLE");

    /* REG2-4b: ImmLockClientImc -> ImmDestroyContext -> touch -> ImmUnlockClientImc */
    if (pImmLockClientImc && pImmUnlockClientImc) {
        void *c2 = pImmCreateContext();
        CHECK(c2 != NULL, "ImmCreateContext c2");
        DWORD *cic = (DWORD *)pImmLockClientImc(c2);
        CHECK(cic != NULL, "ImmLockClientImc c2");
        CHECK(pImmDestroyContext(c2) == TRUE, "ImmDestroyContext c2 while client-locked");
        if (cic) {
            cic[2] = 0x1354BB01u;
            CHECK(cic[2] == 0x1354BB01u, "client-locked IMC alive after DestroyContext");
            SetLastError(0);
            pImmUnlockClientImc(cic);
            CHECK(GetLastError() == ERROR_INVALID_HANDLE,
                  "ImmUnlockClientImc on destroyed IMC sets ERROR_INVALID_HANDLE gle=%lu", GetLastError());
        }
    }

    /* SIB5A-11: thread exit must purge live_imcs (while respecting locked_imcs refcount pinning!) */
    struct imm_worker_out wo; memset(&wo, 0, sizeof(wo));
    HANDLE th = CreateThread(NULL, 0, imm_exit_worker, &wo, 0, NULL);
    CHECK(th != NULL && WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "imm exit worker");
    if (th) CloseHandle(th);
    CHECK(wo.unpinned_himc != NULL && wo.pinned_himc != NULL && wo.pinned_ic_words != NULL,
          "imm worker created both IMCs");
    SetLastError(0);
    CHECK(pImmGetIMCLockCount(wo.unpinned_himc) == 0 && GetLastError() == ERROR_INVALID_HANDLE,
          "SIB5A-11 unpinned live_imcs purged on thread exit gle=%lu", GetLastError());
    if (wo.pinned_ic_words) {
        CHECK(wo.pinned_ic_words[2] == 0x51B5A11u, "SIB5A-11 locked IMC pinned across thread exit");
        SetLastError(0);
        CHECK(pImmUnlockIMC(wo.pinned_himc) == FALSE && GetLastError() == ERROR_INVALID_HANDLE,
              "SIB5A-11 unlock releases thread-exited pinned IMC");
    }
    CHECK(wo.default_himc != NULL && wo.default_ic_words != NULL, "imm worker locked default IMC");
    if (wo.default_ic_words) {
        CHECK(wo.default_ic_words[2] == 0x51B5A12u, "REG2-4 default IMC pinned across thread exit");
        SetLastError(0);
        CHECK(pImmUnlockIMC(wo.default_himc) == FALSE && GetLastError() == ERROR_INVALID_HANDLE,
              "REG2-4 unlock releases thread-exited default IMC");
    }

    if (hw) DestroyWindow(hw);
}

/* ================================================================== 5. SIB5A-13 (Win32u) */
typedef HANDLE   (WINAPI *pNtUserCreateInputContext_t)(UINT_PTR);
typedef BOOL     (WINAPI *pNtUserDestroyInputContext_t)(HANDLE);
typedef UINT_PTR (WINAPI *pNtUserQueryInputContext_t)(HANDLE, UINT);

static pNtUserCreateInputContext_t pW32CreateIMC;
static pNtUserDestroyInputContext_t pW32DestroyIMC;
static pNtUserQueryInputContext_t pW32QueryIMC;

struct w32u_worker_out { HANDLE himc; DWORD tid; UINT_PTR queried_tid; };

static DWORD WINAPI w32u_exit_worker(void *arg)
{
    struct w32u_worker_out *o = (struct w32u_worker_out *)arg;
    o->tid = GetCurrentThreadId();
    o->himc = pW32CreateIMC(0x1354C0DEu);
    if (o->himc) o->queried_tid = pW32QueryIMC(o->himc, 1);
    return 0;
}

static void test_sib5a_13_win32u(void)
{
    HMODULE w32u = LoadLibraryA("win32u.dll");
    CHECK(w32u != NULL, "load win32u");
    if (!w32u) return;
    pW32CreateIMC  = (pNtUserCreateInputContext_t)(void *)GetProcAddress(w32u, "NtUserCreateInputContext");
    pW32DestroyIMC = (pNtUserDestroyInputContext_t)(void *)GetProcAddress(w32u, "NtUserDestroyInputContext");
    pW32QueryIMC   = (pNtUserQueryInputContext_t)(void *)GetProcAddress(w32u, "NtUserQueryInputContext");
    CHECK(pW32CreateIMC && pW32DestroyIMC && pW32QueryIMC, "win32u IMC exports");
    if (!pW32CreateIMC || !pW32DestroyIMC || !pW32QueryIMC) return;

    struct w32u_worker_out wo; memset(&wo, 0, sizeof(wo));
    HANDLE th = CreateThread(NULL, 0, w32u_exit_worker, &wo, 0, NULL);
    CHECK(th != NULL && WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "w32u exit worker");
    if (th) CloseHandle(th);
    CHECK(wo.himc != NULL && wo.queried_tid == wo.tid, "w32u IMC valid while thread alive");

    SetLastError(0);
    UINT_PTR after = pW32QueryIMC(wo.himc, 1);
    CHECK(after == 0 && GetLastError() == ERROR_INVALID_HANDLE,
          "SIB5A-13 w32_imcs purged on thread exit after=%lu gle=%lu", (unsigned long)after, GetLastError());
    SetLastError(0);
    CHECK(pW32DestroyIMC(wo.himc) == FALSE && GetLastError() == ERROR_INVALID_HANDLE,
          "SIB5A-13 NtUserDestroyInputContext returns INVALID_HANDLE after thread exit");
}

/* ================================================================== 6. SIB5B-15 (DDraw Flip release off g_lock) */
typedef HRESULT (WINAPI *pDirectDrawCreateEx_t)(const GUID *, void **, const GUID *, void *);
typedef struct IDD7_ IDD7_;
typedef struct IDDS7_ IDDS7_;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDD7_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDD7_ *);
    ULONG   (WINAPI *Release)(IDD7_ *);
    void   *Compact;
    void   *CreateClipper;
    void   *CreatePalette;
    HRESULT (WINAPI *CreateSurface)(IDD7_ *, void *, IDDS7_ **, void *);
    void   *DuplicateSurface;
    void   *EnumDisplayModes;
    void   *EnumSurfaces;
    void   *FlipToGDISurface;
    void   *GetCaps;
    void   *GetDisplayMode;
    void   *GetFourCCCodes;
    void   *GetGDISurface;
    HRESULT (WINAPI *GetMonitorFrequency)(IDD7_ *, DWORD *);
    void   *GetScanLine;
    void   *GetVerticalBlankStatus;
    void   *Initialize;
    HRESULT (WINAPI *RestoreDisplayMode)(IDD7_ *);
    HRESULT (WINAPI *SetCooperativeLevel)(IDD7_ *, HWND, DWORD);
    HRESULT (WINAPI *SetDisplayMode)(IDD7_ *, DWORD, DWORD, DWORD, DWORD, DWORD);
} IDD7Vtbl_;
struct IDD7_ { const IDD7Vtbl_ *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDDS7_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDDS7_ *);
    ULONG   (WINAPI *Release)(IDDS7_ *);
    void   *AddAttachedSurface;
    void   *AddOverlayDirtyRect;
    void   *Blt;
    void   *BltBatch;
    void   *BltFast;
    void   *DeleteAttachedSurface;
    void   *EnumAttachedSurfaces;
    void   *EnumOverlayZOrders;
    HRESULT (WINAPI *Flip)(IDDS7_ *, IDDS7_ *, DWORD);
    void   *GetAttachedSurface;
    void   *GetBltStatus;
    void   *GetCaps;
    void   *GetClipper;
    void   *GetColorKey;
    void   *GetDC;
    void   *GetFlipStatus;
    void   *GetOverlayPosition;
    void   *GetPalette;
    void   *GetPixelFormat;
    void   *GetSurfaceDesc;
    void   *Initialize;
    void   *IsLost;
    void   *Lock;
    void   *ReleaseDC;
    void   *Restore;
    void   *SetClipper;
    void   *SetColorKey;
    void   *SetOverlayPosition;
    void   *SetPalette;
    void   *Unlock;
    void   *UpdateOverlay;
    void   *UpdateOverlayDisplay;
    void   *UpdateOverlayZOrder;
    void   *GetDDInterface;
    void   *PageLock;
    void   *PageUnlock;
    void   *SetSurfaceDesc;
    HRESULT (WINAPI *SetPrivateData)(IDDS7_ *, const GUID *, void *, DWORD, DWORD);
} IDDS7Vtbl_;
struct IDDS7_ { const IDDS7Vtbl_ *lpVtbl; };

typedef struct {
    DWORD dwSize, dwFlags, dwHeight, dwWidth;
    LONG  lPitch;
    DWORD dwBackBufferCount;
    DWORD dwRefreshRate;
    DWORD dwAlphaBitDepth, dwReserved;
    void *lpSurface;
    DWORD ck1[2], ck2[2], ck3[2], ck4[2];
    DWORD ddpf[8];
    DWORD ddsCaps[4];
    DWORD dwTextureStage;
} DDSD2_;

static pDirectDrawCreateEx_t g_pDDC;
static volatile LONG g_dd_priv_released = 0;
static volatile LONG g_dd_other_thread_ok = 0;

static DWORD WINAPI dd_glock_probe_thread(void *arg)
{
    (void)arg;
    static const GUID IID_IDD7 = { 0x15e65ec0, 0x3b9c, 0x11d2, { 0xb9, 0x2f, 0x00, 0x60, 0x97, 0x97, 0xea, 0x5b } };
    void *p = NULL;
    if (g_pDDC && g_pDDC(NULL, &p, &IID_IDD7, NULL) == 0 && p) {
        IDD7_ *d2 = (IDD7_ *)p;
        DWORD freq = 0;
        d2->lpVtbl->GetMonitorFrequency(d2, &freq);
        d2->lpVtbl->Release(d2);
        InterlockedExchange(&g_dd_other_thread_ok, 1);
    }
    return 0;
}

typedef struct PrivUnk_ PrivUnk_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(PrivUnk_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(PrivUnk_ *);
    ULONG   (WINAPI *Release)(PrivUnk_ *);
} PrivUnkVtbl_;
struct PrivUnk_ { const PrivUnkVtbl_ *lpVtbl; LONG refs; };

static HRESULT WINAPI priv_qi(PrivUnk_ *u, const GUID *iid, void **out) { (void)u; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI priv_addref(PrivUnk_ *u) { return (ULONG)InterlockedIncrement(&u->refs); }
static ULONG   WINAPI priv_release(PrivUnk_ *u)
{
    ULONG r = (ULONG)InterlockedDecrement(&u->refs);
    if (r == 0) {
        InterlockedExchange(&g_dd_priv_released, 1);
        /* If Flip still held g_lock during surf_release(s), this second thread blocks on g_lock -> deadlock! */
        HANDLE t = CreateThread(NULL, 0, dd_glock_probe_thread, NULL, 0, NULL);
        if (t) {
            WaitForSingleObject(t, 3000);
            CloseHandle(t);
        }
    }
    return r;
}
static const PrivUnkVtbl_ g_priv_vtbl = { priv_qi, priv_addref, priv_release };

struct dd_kill_arg { IDD7_ *dd; IDDS7_ *surf; HANDLE go_ev; };
static DWORD WINAPI dd_release_during_flip(void *arg)
{
    struct dd_kill_arg *a = (struct dd_kill_arg *)arg;
    WaitForSingleObject(a->go_ev, 2000);
    Sleep(5); /* land inside Flip's vblank wait */
    a->surf->lpVtbl->Release(a->surf);
    a->dd->lpVtbl->Release(a->dd);
    return 0;
}

static void test_sib5b_15_ddraw_flip_unlock(void)
{
    HMODULE ddmod = LoadLibraryA("ddraw.dll");
    CHECK(ddmod != NULL, "load ddraw");
    if (!ddmod) return;
    g_pDDC = (pDirectDrawCreateEx_t)(void *)GetProcAddress(ddmod, "DirectDrawCreateEx");
    static const GUID IID_IDD7 = { 0x15e65ec0, 0x3b9c, 0x11d2, { 0xb9, 0x2f, 0x00, 0x60, 0x97, 0x97, 0xea, 0x5b } };
    static const GUID priv_guid = { 0x13541354, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA } };
    HWND hw = CreateWindowExW(0, L"STATIC", L"dd_flip", WS_POPUP, 0, 0, 320, 240, NULL, NULL, NULL, NULL);
    void *pdd = NULL;
    if (!g_pDDC || !hw || g_pDDC(NULL, &pdd, &IID_IDD7, NULL) != 0 || !pdd) {
        CHECK(0, "DDrawCreateEx failed");
        if (hw) DestroyWindow(hw);
        return;
    }
    IDD7_ *dd = (IDD7_ *)pdd;
    CHECK(dd->lpVtbl->SetCooperativeLevel(dd, hw, 0x11 /* DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN */) == 0, "DDraw excl");
    CHECK(dd->lpVtbl->SetDisplayMode(dd, 640, 480, 32, 0, 0) == 0, "DDraw mode");

    DDSD2_ sd; memset(&sd, 0, sizeof(sd));
    sd.dwSize = sizeof(sd);
    sd.dwFlags = 0x1 /* DDSD_CAPS */ | 0x20 /* DDSD_BACKBUFFERCOUNT */;
    sd.ddsCaps[0] = 0x200 /* DDSCAPS_PRIMARYSURFACE */ | 0x10 /* DDSCAPS_FLIP */ | 0x8 /* DDSCAPS_COMPLEX */;
    sd.dwBackBufferCount = 1;
    IDDS7_ *surf = NULL;
    CHECK(dd->lpVtbl->CreateSurface(dd, &sd, &surf, NULL) == 0 && surf != NULL, "DDraw CreateSurface flip chain");
    if (surf) {
        PrivUnk_ pu = { &g_priv_vtbl, 1 };
        CHECK(surf->lpVtbl->SetPrivateData(surf, &priv_guid, &pu, sizeof(void *), 0x1 /* DDSPD_IUNKNOWNPOINTER */) == 0,
              "SetPrivateData IUnknown");
        pu.lpVtbl->Release(&pu); /* surface now owns the sole ref */

        /* 1st Flip sets d->last_flip; 2nd Flip with DDFLIP_INTERVAL4 enters the vblank-wait path */
        CHECK(surf->lpVtbl->Flip(surf, NULL, 0x1 /* DDFLIP_WAIT */) == 0, "1st Flip");
        HANDLE go = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct dd_kill_arg ka = { dd, surf, go };
        HANDLE kt = CreateThread(NULL, 0, dd_release_during_flip, &ka, 0, NULL);
        SetEvent(go);
        HRESULT hr = surf->lpVtbl->Flip(surf, NULL, 0x1 /* DDFLIP_WAIT */ | 0x04000000u /* DDFLIP_INTERVAL4 */);
        CHECK(hr == 0, "2nd Flip (vblank wait + last Release) hr=%#lx", (unsigned long)hr);
        if (kt) { WaitForSingleObject(kt, 3000); CloseHandle(kt); }
        CloseHandle(go);
        CHECK(g_dd_priv_released == 1, "SIB5B-15 SetPrivateData IUnknown::Release ran");
        CHECK(g_dd_other_thread_ok == 1, "SIB5B-15 g_lock was NOT held during Flip's surf_release");
    } else {
        dd->lpVtbl->Release(dd);
    }
    DestroyWindow(hw);
}

/* ================================================================== 7. SIB5D-4 (ReadFileEx/WriteFileEx APCs) */
struct apc_rec {
    volatile LONG count;
    DWORD err;
    DWORD bytes;
    OVERLAPPED *ov;
};
static struct apc_rec g_apc_r, g_apc_w, g_apc_c;

static void WINAPI apc_read_cb(DWORD err, DWORD bytes, OVERLAPPED *ov)
{
    g_apc_r.err = err; g_apc_r.bytes = bytes; g_apc_r.ov = ov;
    InterlockedIncrement(&g_apc_r.count);
}
static void WINAPI apc_write_cb(DWORD err, DWORD bytes, OVERLAPPED *ov)
{
    g_apc_w.err = err; g_apc_w.bytes = bytes; g_apc_w.ov = ov;
    InterlockedIncrement(&g_apc_w.count);
}
static void WINAPI apc_cancel_cb(DWORD err, DWORD bytes, OVERLAPPED *ov)
{
    g_apc_c.err = err; g_apc_c.bytes = bytes; g_apc_c.ov = ov;
    InterlockedIncrement(&g_apc_c.count);
}

static void drain_apc(volatile LONG *cnt, DWORD timeout_ms)
{
    DWORD t0 = GetTickCount();
    while (InterlockedCompareExchange(cnt, 0, 0) == 0 && GetTickCount() - t0 < timeout_ms) {
        DWORD r = SleepEx(50, TRUE);
        if (r == WAIT_IO_COMPLETION && InterlockedCompareExchange(cnt, 0, 0) > 0) break;
    }
}

static void test_sib5d_4_mailslot_ex(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS_ (WINAPI *pNtCreateMailslotFile_t)(HANDLE *, DWORD, OA_ *, IOSB_ *, ULONG, ULONG, ULONG, LARGE_INTEGER *);
    pNtCreateMailslotFile_t pCreateMS = (pNtCreateMailslotFile_t)(void *)GetProcAddress(nt, "NtCreateMailslotFile");
    CHECK(pCreateMS != NULL, "NtCreateMailslotFile");
    if (!pCreateMS) return;

    WCHAR ntname[128], wname[128];
    DWORD pid = GetCurrentProcessId();
    swprintf(ntname, 128, L"\\??\\mailslot\\tt_w1354_ms_%lu", (unsigned long)pid);
    swprintf(wname, 128, L"\\\\.\\mailslot\\tt_w1354_ms_%lu", (unsigned long)pid);
    US_ us; OA_ oa; IOSB_ iosb;
    init_us(&us, ntname);
    init_oa(&oa, &us, 0x40 /* OBJ_CASE_INSENSITIVE */);
    memset(&iosb, 0, sizeof(iosb));
    LARGE_INTEGER to; to.QuadPart = -1; /* MAILSLOT_WAIT_FOREVER */
    HANDLE hSrv = NULL;
    /* options = 0 => overlapped / async mailslot server */
    CHECK(pCreateMS(&hSrv, GENERIC_READ | SYNCHRONIZE, &oa, &iosb, 0, 0, 0, &to) == 0 && hSrv != NULL,
          "NtCreateMailslotFile async");
    HANDLE hCli = CreateFileW(wname, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hCli != INVALID_HANDLE_VALUE, "open mailslot client gle=%lu", GetLastError());
    if (!hSrv || hCli == INVALID_HANDLE_VALUE) return;

    memset(&g_apc_r, 0, sizeof(g_apc_r));
    memset(&g_apc_w, 0, sizeof(g_apc_w));
    OVERLAPPED rov; memset(&rov, 0, sizeof(rov));
    HANDLE rsent = (HANDLE)(ULONG_PTR)0x51B5D411u;
    rov.hEvent = rsent;
    char rbuf[32] = { 0 };

    SetLastError(0x1234);
    BOOL ok_r = ReadFileEx(hSrv, rbuf, sizeof(rbuf), &rov, apc_read_cb);
    CHECK(ok_r == TRUE, "SIB5D-4 mailslot ReadFileEx pending returns TRUE gle=%lu", GetLastError());
    CHECK(rov.hEvent == rsent, "SIB5D-4 mailslot ReadFileEx left ov.hEvent untouched");
    CHECK(SleepEx(0, TRUE) == 0 && g_apc_r.count == 0, "mailslot read APC not fired before write");

    OVERLAPPED wov; memset(&wov, 0, sizeof(wov));
    HANDLE wsent = (HANDLE)(ULONG_PTR)0x51B5D422u;
    wov.hEvent = wsent;
    const char *msg = "HELLO_MS_1354";
    BOOL ok_w = WriteFileEx(hCli, msg, (DWORD)strlen(msg), &wov, apc_write_cb);
    CHECK(ok_w == TRUE, "SIB5D-4 mailslot WriteFileEx returns TRUE gle=%lu", GetLastError());
    CHECK(wov.hEvent == wsent, "SIB5D-4 mailslot WriteFileEx left ov.hEvent untouched");

    drain_apc(&g_apc_w.count, 2000);
    drain_apc(&g_apc_r.count, 2000);
    CHECK(g_apc_w.count == 1 && g_apc_w.err == 0 && g_apc_w.bytes == (DWORD)strlen(msg) && g_apc_w.ov == &wov,
          "SIB5D-4 mailslot WriteFileEx APC cnt=%ld err=%lu bytes=%lu", g_apc_w.count, g_apc_w.err, g_apc_w.bytes);
    CHECK(g_apc_r.count == 1 && g_apc_r.err == 0 && g_apc_r.bytes == (DWORD)strlen(msg) && g_apc_r.ov == &rov &&
          memcmp(rbuf, msg, strlen(msg)) == 0,
          "SIB5D-4 mailslot ReadFileEx APC cnt=%ld err=%lu bytes=%lu", g_apc_r.count, g_apc_r.err, g_apc_r.bytes);
    CHECK(rov.hEvent == rsent && wov.hEvent == wsent, "mailslot hEvent sentinels preserved after completion");

    /* CancelIoEx on pending mailslot ReadFileEx must deliver APC with ERROR_OPERATION_ABORTED */
    memset(&g_apc_c, 0, sizeof(g_apc_c));
    OVERLAPPED cov; memset(&cov, 0, sizeof(cov));
    HANDLE csent = (HANDLE)(ULONG_PTR)0x51B5D429u;
    cov.hEvent = csent;
    CHECK(ReadFileEx(hSrv, rbuf, sizeof(rbuf), &cov, apc_cancel_cb) == TRUE, "mailslot 2nd ReadFileEx pending");
    CHECK(CancelIoEx(hSrv, &cov) == TRUE, "CancelIoEx on mailslot ReadFileEx");
    drain_apc(&g_apc_c.count, 2000);
    CHECK(g_apc_c.count == 1 && g_apc_c.err == ERROR_OPERATION_ABORTED && g_apc_c.ov == &cov && cov.hEvent == csent,
          "SIB5D-4 mailslot CancelIoEx APC cnt=%ld err=%lu", g_apc_c.count, g_apc_c.err);

    /* Bad buffer probes in file_io_ex must fail cleanly without faulting */
    {
        OVERLAPPED bov; memset(&bov, 0, sizeof(bov));
        SetLastError(0);
        CHECK(ReadFileEx(hSrv, (void *)(ULONG_PTR)0x1000, 16, &bov, apc_read_cb) == FALSE &&
              GetLastError() == ERROR_NOACCESS,
              "SIB5D-4 ReadFileEx bad buffer returns ERROR_NOACCESS gle=%lu", GetLastError());
        SetLastError(0);
        CHECK(WriteFileEx(hCli, (void *)(ULONG_PTR)0x1000, 16, &bov, apc_write_cb) == FALSE &&
              GetLastError() == ERROR_INVALID_USER_BUFFER,
              "SIB5D-4 WriteFileEx bad buffer returns ERROR_INVALID_USER_BUFFER gle=%lu", GetLastError());
    }

    CloseHandle(hCli);
    CloseHandle(hSrv);
}

/* ================================================================== 8a. SIB3-A4 (CancelSynchronousIo LockFileEx + COM) */
struct flock_sync_arg { HANDLE h; HANDLE ready; BOOL ok; DWORD err; };
static DWORD WINAPI flock_sync_worker(void *arg)
{
    struct flock_sync_arg *a = (struct flock_sync_arg *)arg;
    OVERLAPPED ov; memset(&ov, 0, sizeof(ov));
    SetEvent(a->ready);
    SetLastError(0);
    a->ok = LockFileEx(a->h, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ov);
    a->err = GetLastError();
    return 0;
}

static void test_sib3_a4_flock_cancel_sync(void)
{
    char dir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(sizeof(dir), dir);
    snprintf(path, sizeof(path), "%s\\tt_w1354_fl_%lu.tmp", dir, (unsigned long)GetCurrentProcessId());
    HANDLE h1 = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE h2 = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE, "open temp files for LockFileEx");
    if (h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE) {
        OVERLAPPED ov1; memset(&ov1, 0, sizeof(ov1));
        CHECK(LockFileEx(h1, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov1), "lock h1");
        HANDLE ready = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct flock_sync_arg fa = { h2, ready, TRUE, 0 };
        HANDLE th = CreateThread(NULL, 0, flock_sync_worker, &fa, 0, NULL);
        WaitForSingleObject(ready, 2000);
        Sleep(30);
        BOOL cancelled = CancelSynchronousIo(th);
        CHECK(cancelled == TRUE, "SIB3-A4 CancelSynchronousIo(LockFileEx) gle=%lu", GetLastError());
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "LockFileEx worker exited promptly");
        CHECK(fa.ok == FALSE && fa.err == ERROR_OPERATION_ABORTED,
              "SIB3-A4 LockFileEx aborted ok=%d err=%lu", fa.ok, fa.err);
        CloseHandle(th);
        CloseHandle(ready);
        UnlockFileEx(h1, 0, 1, 0, &ov1);
    }
    if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
    if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
    DeleteFileA(path);
}

/* ================================================================== 7b & 8b. COM (--comm) */
struct comm_sync_arg { HANDLE h; HANDLE ready; BOOL ok; DWORD err; };
static DWORD WINAPI comm_sync_worker(void *arg)
{
    struct comm_sync_arg *a = (struct comm_sync_arg *)arg;
    char buf[16]; DWORD got = 0;
    SetEvent(a->ready);
    SetLastError(0);
    a->ok = ReadFile(a->h, buf, sizeof(buf), &got, NULL);
    a->err = GetLastError();
    return 0;
}

static void test_comm_ex_and_cancel_sync(void)
{
    /* Part 1: SIB5D-4 Overlapped ReadFileEx / WriteFileEx on COM8 loopback */
    HANDLE h = CreateFileA("\\\\.\\COM8", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "open COM8 overlapped gle=%lu", GetLastError());
    if (h != INVALID_HANDLE_VALUE) {
        COMMTIMEOUTS to; memset(&to, 0, sizeof(to));
        SetCommTimeouts(h, &to); /* infinite wait */
        PurgeComm(h, PURGE_RXCLEAR | PURGE_TXCLEAR);

        memset(&g_apc_r, 0, sizeof(g_apc_r));
        memset(&g_apc_w, 0, sizeof(g_apc_w));
        OVERLAPPED rov; memset(&rov, 0, sizeof(rov));
        HANDLE rsent = (HANDLE)(ULONG_PTR)0x51B5D433u;
        rov.hEvent = rsent;
        char rbuf[8] = { 0 };
        BOOL ok_r = ReadFileEx(h, rbuf, 4, &rov, apc_read_cb);
        CHECK(ok_r == TRUE, "SIB5D-4 COM ReadFileEx pending returns TRUE gle=%lu", GetLastError());
        CHECK(rov.hEvent == rsent, "SIB5D-4 COM ReadFileEx left ov.hEvent untouched");

        OVERLAPPED wov; memset(&wov, 0, sizeof(wov));
        HANDLE wsent = (HANDLE)(ULONG_PTR)0x51B5D444u;
        wov.hEvent = wsent;
        BOOL ok_w = WriteFileEx(h, "W135", 4, &wov, apc_write_cb);
        CHECK(ok_w == TRUE, "SIB5D-4 COM WriteFileEx returns TRUE gle=%lu", GetLastError());
        CHECK(wov.hEvent == wsent, "SIB5D-4 COM WriteFileEx left ov.hEvent untouched");

        drain_apc(&g_apc_w.count, 3000);
        drain_apc(&g_apc_r.count, 3000);
        CHECK(g_apc_w.count == 1 && g_apc_w.err == 0 && g_apc_w.bytes == 4 && g_apc_w.ov == &wov,
              "SIB5D-4 COM WriteFileEx APC cnt=%ld err=%lu bytes=%lu", g_apc_w.count, g_apc_w.err, g_apc_w.bytes);
        CHECK(g_apc_r.count == 1 && g_apc_r.err == 0 && g_apc_r.bytes == 4 && g_apc_r.ov == &rov &&
              memcmp(rbuf, "W135", 4) == 0,
              "SIB5D-4 COM ReadFileEx APC cnt=%ld err=%lu bytes=%lu", g_apc_r.count, g_apc_r.err, g_apc_r.bytes);
        CHECK(rov.hEvent == rsent && wov.hEvent == wsent, "COM hEvent sentinels untouched after completion");

        /* CancelIoEx on pending COM ReadFileEx */
        memset(&g_apc_c, 0, sizeof(g_apc_c));
        OVERLAPPED cov; memset(&cov, 0, sizeof(cov));
        HANDLE csent = (HANDLE)(ULONG_PTR)0x51B5D449u;
        cov.hEvent = csent;
        CHECK(ReadFileEx(h, rbuf, 4, &cov, apc_cancel_cb) == TRUE, "COM 2nd ReadFileEx pending");
        CHECK(CancelIoEx(h, &cov) == TRUE, "CancelIoEx on COM ReadFileEx");
        drain_apc(&g_apc_c.count, 3000);
        CHECK(g_apc_c.count == 1 && g_apc_c.err == ERROR_OPERATION_ABORTED && g_apc_c.ov == &cov && cov.hEvent == csent,
              "SIB5D-4 COM CancelIoEx APC cnt=%ld err=%lu", g_apc_c.count, g_apc_c.err);

        CloseHandle(h);
    }

    /* Part 2: SIB3-A4 CancelSynchronousIo on synchronous COM ReadFile */
    HANDLE hs = CreateFileA("\\\\.\\COM8", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hs != INVALID_HANDLE_VALUE, "open COM8 sync gle=%lu", GetLastError());
    if (hs != INVALID_HANDLE_VALUE) {
        /* COM port must never be classified as a console handle */
        DWORD cm = 0;
        SetLastError(0);
        CHECK(GetConsoleMode(hs, &cm) == FALSE && GetLastError() == ERROR_INVALID_HANDLE,
              "COM port is not a console handle gle=%lu", GetLastError());
        CHECK(FlushFileBuffers(hs) == TRUE, "FlushFileBuffers(COM) succeeds gle=%lu", GetLastError());
        COMMTIMEOUTS to; memset(&to, 0, sizeof(to));
        SetCommTimeouts(hs, &to);
        PurgeComm(hs, PURGE_RXCLEAR | PURGE_TXCLEAR);
        HANDLE ready = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct comm_sync_arg ca = { hs, ready, TRUE, 0 };
        HANDLE th = CreateThread(NULL, 0, comm_sync_worker, &ca, 0, NULL);
        WaitForSingleObject(ready, 2000);
        Sleep(40);
        BOOL cancelled = CancelSynchronousIo(th);
        CHECK(cancelled == TRUE, "SIB3-A4 CancelSynchronousIo(COM ReadFile) gle=%lu", GetLastError());
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "COM sync worker exited promptly");
        CHECK(ca.ok == FALSE && ca.err == ERROR_OPERATION_ABORTED,
              "SIB3-A4 COM sync ReadFile aborted ok=%d err=%lu", ca.ok, ca.err);
        CloseHandle(th);
        CloseHandle(ready);
        CloseHandle(hs);
    }
}

/* ================================================================== 7c. HID (--hid) */
static void test_hid_ex_apc(void)
{
    HMODULE sa = LoadLibraryA("setupapi.dll");
    CHECK(sa != NULL, "load setupapi");
    if (!sa) return;
    typedef struct { DWORD cbSize; GUID InterfaceClassGuid; DWORD Flags; ULONG_PTR Reserved; } IFD_;
    typedef struct { DWORD cbSize; WCHAR DevicePath[512]; } DETW_;
    typedef HANDLE (WINAPI *pDevs_t)(const GUID *, LPCWSTR, HWND, DWORD);
    typedef BOOL   (WINAPI *pEnum_t)(HANDLE, void *, const GUID *, DWORD, IFD_ *);
    typedef BOOL   (WINAPI *pDet_t)(HANDLE, IFD_ *, DETW_ *, DWORD, DWORD *, void *);
    typedef BOOL   (WINAPI *pDest_t)(HANDLE);
    pDevs_t pDevs = (pDevs_t)(void *)GetProcAddress(sa, "SetupDiGetClassDevsW");
    pEnum_t pEnum = (pEnum_t)(void *)GetProcAddress(sa, "SetupDiEnumDeviceInterfaces");
    pDet_t  pDet  = (pDet_t)(void *)GetProcAddress(sa, "SetupDiGetDeviceInterfaceDetailW");
    pDest_t pDest = (pDest_t)(void *)GetProcAddress(sa, "SetupDiDestroyDeviceInfoList");
    if (!pDevs || !pEnum || !pDet || !pDest) { CHECK(0, "setupapi exports"); return; }

    static const GUID hid_guid = { 0x4D1E55B2, 0xF16F, 0x11CF, { 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };
    WCHAR path[512] = { 0 };
    for (int tries = 0; tries < 40 && !path[0]; tries++) {
        HANDLE set = pDevs(&hid_guid, NULL, NULL, 0x12);
        if (set != INVALID_HANDLE_VALUE) {
            for (DWORD i = 0; i < 32; i++) {
                IFD_ ifd; memset(&ifd, 0, sizeof(ifd)); ifd.cbSize = sizeof(ifd);
                if (!pEnum(set, NULL, &hid_guid, i, &ifd)) break;
                DETW_ det; memset(&det, 0, sizeof(det));
                det.cbSize = (sizeof(void *) == 8) ? 8 : 6;
                if (pDet(set, &ifd, &det, sizeof(det), NULL, NULL)) {
                    if (wcsstr(det.DevicePath, L"vid_054c&pid_0ce6") || wcsstr(det.DevicePath, L"VID_054C&PID_0CE6")) {
                        wcsncpy(path, det.DevicePath, 511);
                        break;
                    }
                }
            }
            pDest(set);
        }
        if (!path[0]) Sleep(50);
    }
    CHECK(path[0] != 0, "found fake HID device");
    if (!path[0]) return;

    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "open fake HID gle=%lu", GetLastError());
    if (h == INVALID_HANDLE_VALUE) return;

    memset(&g_apc_r, 0, sizeof(g_apc_r));
    memset(&g_apc_w, 0, sizeof(g_apc_w));
    OVERLAPPED rov; memset(&rov, 0, sizeof(rov));
    HANDLE rsent = (HANDLE)(ULONG_PTR)0x51B5D455u;
    rov.hEvent = rsent;
    BYTE rbuf[16]; memset(rbuf, 0xCC, sizeof(rbuf));
    CHECK(ReadFileEx(h, rbuf, sizeof(rbuf), &rov, apc_read_cb) == TRUE,
          "SIB5D-4 HID ReadFileEx pending returns TRUE gle=%lu", GetLastError());
    CHECK(rov.hEvent == rsent, "SIB5D-4 HID ReadFileEx left ov.hEvent untouched");

    OVERLAPPED wov; memset(&wov, 0, sizeof(wov));
    HANDLE wsent = (HANDLE)(ULONG_PTR)0x51B5D466u;
    wov.hEvent = wsent;
    BYTE out[2] = { 0, 0x5B };
    CHECK(WriteFileEx(h, out, 2, &wov, apc_write_cb) == TRUE,
          "SIB5D-4 HID WriteFileEx returns TRUE gle=%lu", GetLastError());
    CHECK(wov.hEvent == wsent, "SIB5D-4 HID WriteFileEx left ov.hEvent untouched");

    drain_apc(&g_apc_w.count, 3000);
    drain_apc(&g_apc_r.count, 3000);
    CHECK(g_apc_w.count == 1 && g_apc_w.err == 0 && g_apc_w.bytes == 2 && g_apc_w.ov == &wov,
          "SIB5D-4 HID WriteFileEx APC cnt=%ld err=%lu bytes=%lu", g_apc_w.count, g_apc_w.err, g_apc_w.bytes);
    CHECK(g_apc_r.count == 1 && g_apc_r.err == 0 && g_apc_r.bytes > 0 && g_apc_r.ov == &rov,
          "SIB5D-4 HID ReadFileEx APC cnt=%ld err=%lu bytes=%lu", g_apc_r.count, g_apc_r.err, g_apc_r.bytes);
    CHECK(rov.hEvent == rsent && wov.hEvent == wsent, "HID hEvent sentinels untouched after completion");

    /* CancelIoEx on pending HID ReadFileEx */
    memset(&g_apc_c, 0, sizeof(g_apc_c));
    OVERLAPPED cov; memset(&cov, 0, sizeof(cov));
    HANDLE csent = (HANDLE)(ULONG_PTR)0x51B5D469u;
    cov.hEvent = csent;
    CHECK(ReadFileEx(h, rbuf, sizeof(rbuf), &cov, apc_cancel_cb) == TRUE, "HID 2nd ReadFileEx pending");
    CHECK(CancelIoEx(h, &cov) == TRUE, "CancelIoEx on HID ReadFileEx");
    drain_apc(&g_apc_c.count, 3000);
    CHECK(g_apc_c.count == 1 && g_apc_c.err == ERROR_OPERATION_ABORTED && g_apc_c.ov == &cov && cov.hEvent == csent,
          "SIB5D-4 HID CancelIoEx APC cnt=%ld err=%lu", g_apc_c.count, g_apc_c.err);

    CloseHandle(h);
}

/* ================================================================== 8c. Timer2 shared tm_period_ns (cross-process) */
typedef NTSTATUS_ (WINAPI *pNtCreateTimer2_t)(HANDLE *, void *, OA_ *, ULONG, ACCESS_MASK);
typedef NTSTATUS_ (WINAPI *pNtSetTimer2_t)(HANDLE, const LARGE_INTEGER *, const LARGE_INTEGER *, void *);
typedef NTSTATUS_ (WINAPI *pNtOpenTimer_t)(HANDLE *, ACCESS_MASK, OA_ *);

static int run_timer2_child(const char *tag)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtOpenTimer_t pOpenT = (pNtOpenTimer_t)(void *)GetProcAddress(nt, "NtOpenTimer");
    if (!pOpenT) return 10;

    WCHAR tname[128], ev_rdy[128], ev_go[128];
    swprintf(tname, 128, L"\\BaseNamedObjects\\tt_w1354_t2_%hs", tag);
    swprintf(ev_rdy, 128, L"tt_w1354_rdy_%hs", tag);
    swprintf(ev_go, 128, L"tt_w1354_go_%hs", tag);

    US_ us; OA_ oa;
    init_us(&us, tname);
    init_oa(&oa, &us, 0);
    HANDLE ht = NULL;
    if (pOpenT(&ht, SYNCHRONIZE | 0x2 /* TIMER_MODIFY_STATE */, &oa) != 0 || !ht) return 11;

    HANDLE hRdy = OpenEventW(EVENT_MODIFY_STATE, FALSE, ev_rdy);
    HANDLE hGo  = OpenEventW(SYNCHRONIZE, FALSE, ev_go);
    if (!hRdy || !hGo) { CloseHandle(ht); return 12; }

    /* Tell parent we opened the Timer2 BEFORE parent arms it */
    SetEvent(hRdy);
    if (WaitForSingleObject(hGo, 5000) != WAIT_OBJECT_0) { CloseHandle(ht); return 13; }

    /* First expiry anchors start; then measure 20 periodic intervals driven solely by child's timer thread.
     * Parent set period = 19000 * 100ns = 1.9ms (s->period = 1ms, tm_period_ns = 1.9ms).
     * 20 intervals @ 1.9ms = 38ms; if tm_period_ns wasn't propagated, fallback 1ms would be ~20ms. */
    if (WaitForSingleObject(ht, 3000) != WAIT_OBJECT_0) { CloseHandle(ht); return 14; }
    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);
    for (int i = 0; i < 20; i++) {
        if (WaitForSingleObject(ht, 3000) != WAIT_OBJECT_0) { CloseHandle(ht); return 15; }
    }
    QueryPerformanceCounter(&t1);
    double ms = (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;
    CloseHandle(hRdy);
    CloseHandle(hGo);
    CloseHandle(ht);
    if (ms < 30.0) {
        fprintf(stderr, "timer2 child FAIL: 20 intervals took only %.2f ms (expected >= 30 ms for 1.9ms tm_period_ns)\n", ms);
        return 16;
    }
    return 0;
}

static void test_timer2_shared_period_ns(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtCreateTimer2_t pCreateT2 = (pNtCreateTimer2_t)(void *)GetProcAddress(nt, "NtCreateTimer2");
    pNtSetTimer2_t pSetT2 = (pNtSetTimer2_t)(void *)GetProcAddress(nt, "NtSetTimer2");
    CHECK(pCreateT2 && pSetT2, "NtCreateTimer2 / NtSetTimer2 exports");
    if (!pCreateT2 || !pSetT2) return;

    char tag[64];
    snprintf(tag, sizeof(tag), "%lu", (unsigned long)GetCurrentProcessId());
    WCHAR tname[128], ev_rdy[128], ev_go[128];
    swprintf(tname, 128, L"\\BaseNamedObjects\\tt_w1354_t2_%hs", tag);
    swprintf(ev_rdy, 128, L"tt_w1354_rdy_%hs", tag);
    swprintf(ev_go, 128, L"tt_w1354_go_%hs", tag);

    US_ us; OA_ oa;
    init_us(&us, tname);
    init_oa(&oa, &us, 0);
    HANDLE ht = NULL;
    /* SynchronizationTimer (auto-reset): flags = 0 */
    CHECK(pCreateT2(&ht, NULL, &oa, 0, TIMER_ALL_ACCESS) == 0 && ht != NULL, "NtCreateTimer2 named");
    HANDLE hRdy = CreateEventW(NULL, TRUE, FALSE, ev_rdy);
    HANDLE hGo  = CreateEventW(NULL, TRUE, FALSE, ev_go);
    CHECK(hRdy && hGo, "timer2 sync events");
    if (!ht || !hRdy || !hGo) return;

    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, exe, sizeof(exe));
    snprintf(cmd, sizeof(cmd), "\"%s\" --timer2-child %s", exe, tag);
    STARTUPINFOA si; memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    PROCESS_INFORMATION pi; memset(&pi, 0, sizeof(pi));
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn timer2 child");
    if (pi.hProcess) {
        CHECK(WaitForSingleObject(hRdy, 5000) == WAIT_OBJECT_0, "timer2 child opened handle");
        /* Arm AFTER child already opened the shared Timer2: period = 19000 * 100ns = 1.9ms */
        LARGE_INTEGER due, period;
        due.QuadPart = -10000LL;   /* 1ms */
        period.QuadPart = 19000LL; /* 1.9ms -> s->period=1ms, tm_period_ns=1.9ms */
        CHECK(pSetT2(ht, &due, &period, NULL) == 0, "NtSetTimer2 periodic 1.9ms");
        /* Close parent handle so ONLY child's timer thread advances the periodic timer */
        CloseHandle(ht);
        ht = NULL;
        SetEvent(hGo);
        CHECK(WaitForSingleObject(pi.hProcess, 8000) == WAIT_OBJECT_0, "timer2 child finished");
        DWORD code = 999;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "Timer2 cross-process tm_period_ns child exit=%lu", (unsigned long)code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    if (ht) CloseHandle(ht);
    CloseHandle(hRdy);
    CloseHandle(hGo);
}

int main(int argc, char **argv)
{
    int run_comm = 0, run_hid = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--timer2-child") && i + 1 < argc)
            return run_timer2_child(argv[i + 1]);
        if (!strcmp(argv[i], "--comm")) run_comm = 1;
        if (!strcmp(argv[i], "--hid")) run_hid = 1;
    }

    test_arc1_and_arc3();
    test_reg2_4_and_sib5a_11_imm();
    test_sib5a_13_win32u();
    test_sib5b_15_ddraw_flip_unlock();
    test_sib5d_4_mailslot_ex();
    test_sib3_a4_flock_cancel_sync();
    test_timer2_shared_period_ns();
    if (run_comm) test_comm_ex_and_cancel_sync();
    if (run_hid) test_hid_ex_apc();

    printf("wave_1354_arc_imm_apc_final: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("WAVE_1354_ARC_IMM_APC_FINAL OK\n");
    return g_fail ? 1 : 0;
}

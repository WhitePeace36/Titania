/*
 * Focused dual-arch regression test for Bug Hunt 73 Domain-4 (WSI, Graphics, Audio, Input):
 *   - H73-WSI-01: winmm waveInStop / waveInReset / waveOutWrite queued header completion under guarded done vector.
 *   - H73-WSI-03: Vulkan pNext deque guards + unbounded (>1024 WCHAR) Win32 external object names in Vulkan and D3DKMT.
 *   - H73-WSI-04: DirectInput EnumEffectsInFile (FORC + legacy RIFF) multi-axis try_vec_grow parsing.
 *   - H73-WSI-05: winmm waveOutOpen/waveInOpen snapshot_fmt large cbSize + PAGE_NOACCESS extra bytes + TOCTOU stress.
 *   - H73-WSI-P3-1: DirectSound nested fx_lock -> DsLock under SuspendThread stress (no 250 ms ABBA stalls).
 *   - H73-WSI-P3-2: DirectSound snapshot_format fault/extensible handling + DirectSoundEnumerateW / CaptureEnumerateW.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define DIRECTINPUT_VERSION 0x0800
#include <windows.h>
#include <mmsystem.h>
#include <mmreg.h>
#include <dsound.h>
#include <dinput.h>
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

static void wr32(BYTE *p, DWORD v)
{
    p[0] = (BYTE)(v & 0xFFu);
    p[1] = (BYTE)((v >> 8) & 0xFFu);
    p[2] = (BYTE)((v >> 16) & 0xFFu);
    p[3] = (BYTE)((v >> 24) & 0xFFu);
}

/* ------------------------------------------------------------------ 1. H73-WSI-05: winmm snapshot_fmt */
typedef struct {
    BYTE *page;
    volatile LONG stop;
} ToctouCtx;

static DWORD WINAPI toctou_flipper(void *arg)
{
    ToctouCtx *ctx = (ToctouCtx *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        VirtualProtect(ctx->page, 4096, PAGE_NOACCESS, &oldp);
        VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &oldp);
    }
    return 0;
}

static void test_winmm_snapshot_fmt(void)
{
    /* 1a. Large cbSize (8192 bytes) on readable memory with MSADPCM tag (0x0002) */
    size_t sz = sizeof(WAVEFORMATEX) + 8192;
    WAVEFORMATEX *big = (WAVEFORMATEX *)calloc(1, sz);
    CHECK(big != NULL, "calloc big WAVEFORMATEX");
    if (big) {
        big->wFormatTag = 0x0002; /* WAVE_FORMAT_ADPCM */
        big->nChannels = 1;
        big->nSamplesPerSec = 22050;
        big->nBlockAlign = 256;
        big->nAvgBytesPerSec = 11025;
        big->wBitsPerSample = 4;
        big->cbSize = 8192;
        MMRESULT r1 = waveOutOpen(NULL, WAVE_MAPPER, big, 0, 0, WAVE_FORMAT_QUERY);
        CHECK(r1 == MMSYSERR_NOERROR || r1 == WAVERR_BADFORMAT || r1 == MMSYSERR_NODRIVER,
              "waveOutOpen(QUERY, big cbSize=8192) -> %u", (unsigned)r1);
        MMRESULT r2 = waveInOpen(NULL, WAVE_MAPPER, big, 0, 0, WAVE_FORMAT_QUERY);
        CHECK(r2 == MMSYSERR_NOERROR || r2 == WAVERR_BADFORMAT || r2 == MMSYSERR_NODRIVER,
              "waveInOpen(QUERY, big cbSize=8192) -> %u", (unsigned)r2);
        free(big);
    }

    /* 1b. Extra bytes straddling PAGE_NOACCESS guard page -> MMSYSERR_INVALPARAM (no crash) */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages");
    if (pages) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect guard page");
        WAVEFORMATEX *edge = (WAVEFORMATEX *)(pages + 4096 - sizeof(WAVEFORMATEX));
        memset(edge, 0, sizeof(*edge));
        edge->wFormatTag = 0x0002; /* MSADPCM -> reads 18 + cbSize */
        edge->nChannels = 1;
        edge->nSamplesPerSec = 22050;
        edge->nBlockAlign = 256;
        edge->wBitsPerSample = 4;
        edge->cbSize = 2048;
        MMRESULT ro = waveOutOpen(NULL, WAVE_MAPPER, edge, 0, 0, WAVE_FORMAT_QUERY);
        CHECK(ro == MMSYSERR_INVALPARAM, "waveOutOpen(faulting extra bytes) -> %u (want INVALPARAM)", (unsigned)ro);
        MMRESULT ri = waveInOpen(NULL, WAVE_MAPPER, edge, 0, 0, WAVE_FORMAT_QUERY);
        CHECK(ri == MMSYSERR_INVALPARAM, "waveInOpen(faulting extra bytes) -> %u (want INVALPARAM)", (unsigned)ri);

        /* 1c. Concurrent VirtualProtect RW <-> NOACCESS TOCTOU stress on extra bytes */
        ToctouCtx tctx = { pages + 4096, 0 };
        HANDLE th = CreateThread(NULL, 0, toctou_flipper, &tctx, 0, NULL);
        CHECK(th != NULL, "CreateThread toctou_flipper");
        if (th) {
            for (int i = 0; i < 200; i++) {
                MMRESULT r = waveOutOpen(NULL, WAVE_MAPPER, edge, 0, 0, WAVE_FORMAT_QUERY);
                CHECK(r == MMSYSERR_INVALPARAM || r == WAVERR_BADFORMAT || r == MMSYSERR_NOERROR || r == MMSYSERR_NODRIVER,
                      "waveOutOpen TOCTOU iter %d -> %u", i, (unsigned)r);
            }
            InterlockedExchange(&tctx.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        VirtualFree(pages, 0, MEM_RELEASE);
    }
}

/* ------------------------------------------------------------------ 2. H73-WSI-01: waveIn / waveOut done */
static void test_winmm_wave_done(void)
{
    WAVEFORMATEX pcm;
    memset(&pcm, 0, sizeof pcm);
    pcm.wFormatTag = WAVE_FORMAT_PCM;
    pcm.nChannels = 1;
    pcm.nSamplesPerSec = 44100;
    pcm.wBitsPerSample = 16;
    pcm.nBlockAlign = 2;
    pcm.nAvgBytesPerSec = 88200;

    /* 2a. waveIn: queue 16 headers, start, stop, reset -> every header returns WHDR_DONE */
    if (waveInGetNumDevs() > 0) {
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        HWAVEIN hwi = NULL;
        MMRESULT r = waveInOpen(&hwi, WAVE_MAPPER, &pcm, (DWORD_PTR)ev, 0, CALLBACK_EVENT);
        CHECK(r == MMSYSERR_NOERROR && hwi != NULL, "waveInOpen -> %u", (unsigned)r);
        if (r == MMSYSERR_NOERROR && hwi) {
            enum { N = 16 };
            WAVEHDR hdrs[N];
            BYTE bufs[N][1024];
            memset(hdrs, 0, sizeof hdrs);
            memset(bufs, 0, sizeof bufs);
            for (int i = 0; i < N; i++) {
                hdrs[i].lpData = (LPSTR)bufs[i];
                hdrs[i].dwBufferLength = sizeof bufs[i];
                CHECK(waveInPrepareHeader(hwi, &hdrs[i], sizeof(WAVEHDR)) == MMSYSERR_NOERROR, "waveInPrepareHeader %d", i);
                CHECK(waveInAddBuffer(hwi, &hdrs[i], sizeof(WAVEHDR)) == MMSYSERR_NOERROR, "waveInAddBuffer %d", i);
            }
            CHECK(waveInStart(hwi) == MMSYSERR_NOERROR, "waveInStart");
            Sleep(30);
            CHECK(waveInStop(hwi) == MMSYSERR_NOERROR, "waveInStop");
            CHECK(waveInReset(hwi) == MMSYSERR_NOERROR, "waveInReset");
            for (int i = 0; i < N; i++) {
                CHECK((hdrs[i].dwFlags & WHDR_DONE) != 0, "waveIn hdr[%d] missing WHDR_DONE after reset", i);
                CHECK(waveInUnprepareHeader(hwi, &hdrs[i], sizeof(WAVEHDR)) == MMSYSERR_NOERROR, "waveInUnprepareHeader %d", i);
            }
            CHECK(waveInClose(hwi) == MMSYSERR_NOERROR, "waveInClose");
        }
        if (ev) CloseHandle(ev);
    }

    /* 2b. waveOut: queue 8 short headers, let pump/reset complete all */
    if (waveOutGetNumDevs() > 0) {
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        HWAVEOUT hwo = NULL;
        MMRESULT r = waveOutOpen(&hwo, WAVE_MAPPER, &pcm, (DWORD_PTR)ev, 0, CALLBACK_EVENT);
        CHECK(r == MMSYSERR_NOERROR && hwo != NULL, "waveOutOpen -> %u", (unsigned)r);
        if (r == MMSYSERR_NOERROR && hwo) {
            enum { N = 8 };
            WAVEHDR hdrs[N];
            BYTE bufs[N][512];
            memset(hdrs, 0, sizeof hdrs);
            memset(bufs, 0, sizeof bufs);
            for (int i = 0; i < N; i++) {
                hdrs[i].lpData = (LPSTR)bufs[i];
                hdrs[i].dwBufferLength = sizeof bufs[i];
                CHECK(waveOutPrepareHeader(hwo, &hdrs[i], sizeof(WAVEHDR)) == MMSYSERR_NOERROR, "waveOutPrepareHeader %d", i);
                CHECK(waveOutWrite(hwo, &hdrs[i], sizeof(WAVEHDR)) == MMSYSERR_NOERROR, "waveOutWrite %d", i);
            }
            Sleep(40);
            CHECK(waveOutReset(hwo) == MMSYSERR_NOERROR, "waveOutReset");
            for (int i = 0; i < N; i++) {
                CHECK((hdrs[i].dwFlags & WHDR_DONE) != 0, "waveOut hdr[%d] missing WHDR_DONE", i);
                CHECK(waveOutUnprepareHeader(hwo, &hdrs[i], sizeof(WAVEHDR)) == MMSYSERR_NOERROR, "waveOutUnprepareHeader %d", i);
            }
            CHECK(waveOutClose(hwo) == MMSYSERR_NOERROR, "waveOutClose");
        }
        if (ev) CloseHandle(ev);
    }
}

/* ------------------------------------------------------------------ 3. H73-WSI-03: D3DKMT & Vulkan >1024-WCHAR names + pNext */
typedef struct { UINT hAdapter; LUID AdapterLuid; ULONG NumOfSources; BOOL bPrecise; } KMT_ADAPTERINFO_;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO_ Adapters[16]; } KMT_ENUMADAPTERS_;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER_;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags, hDevice;
    void *pCommandBuffer; UINT CommandBufferSize;
    void *pAllocationList; UINT AllocationListSize;
    void *pPatchLocationList; UINT PatchLocationListSize;
} KMT_CREATEDEVICE_;
typedef struct { UINT hDevice; } KMT_DESTROYDEVICE_;
typedef struct {
    UINT Type;
    UINT Flags;
    union {
        struct {
            UINT64 InitialFenceValue;
            void *FenceValueCPUVirtualAddress;
            UINT64 FenceValueGPUVirtualAddress;
            UINT EngineAffinity;
        } MonitoredFence;
        UINT64 Reserved[8];
    };
    UINT SharedHandle;
} KMT_SYNCINFO2_;
typedef struct {
    UINT hDevice;
    KMT_SYNCINFO2_ Info;
    UINT hSyncObject;
} KMT_CREATESYNC2_;
typedef struct { UINT hSyncObject; } KMT_DESTROYSYNC_;
typedef struct { USHORT Length; USHORT MaximumLength; PWSTR Buffer; } USTR_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OA_;
typedef struct {
    DWORD dwDesiredAccess;
    OA_ *pObjAttrib;
    HANDLE hNtHandle;
} KMT_OPENNTHANDLEFROMNAME_;

typedef LONG (WINAPI *kmt_fn)(void *);
typedef LONG (WINAPI *kmt_share_fn)(UINT, const UINT *, void *, DWORD, HANDLE *);

static void build_long_name(WCHAR *buf, size_t cap, const WCHAR *tag, WCHAR suffix)
{
    int n = swprintf(buf, cap, L"Local\\tt_h73_%ls_%lu_", tag, (unsigned long)GetCurrentProcessId());
    if (n < 0) n = 0;
    size_t pos = (size_t)n;
    while (pos < 1200 && pos + 2 < cap) buf[pos++] = L'A';
    buf[pos++] = suffix;
    buf[pos] = 0;
}

static void test_d3dkmt_long_name(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "LoadLibraryA(gdi32.dll)");
    if (!gdi) return;
    kmt_fn pEnum   = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTEnumAdapters");
    kmt_fn pClose  = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    kmt_fn pCDev   = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateDevice");
    kmt_fn pDDev   = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    kmt_fn pCSync  = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateSynchronizationObject2");
    kmt_fn pDSync  = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroySynchronizationObject");
    kmt_fn pOpenNm = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTOpenSyncObjectNtHandleFromName");
    kmt_share_fn pShare = (kmt_share_fn)(void *)GetProcAddress(gdi, "D3DKMTShareObjects");
    CHECK(pEnum && pClose && pCDev && pDDev && pCSync && pDSync && pOpenNm && pShare, "D3DKMT exports missing");
    if (!pEnum || !pClose || !pCDev || !pDDev || !pCSync || !pDSync || !pOpenNm || !pShare) return;

    KMT_ENUMADAPTERS_ ea;
    memset(&ea, 0, sizeof ea);
    CHECK(pEnum(&ea) == 0 && ea.NumAdapters > 0, "D3DKMTEnumAdapters");
    if (!ea.NumAdapters) return;
    UINT ad = ea.Adapters[0].hAdapter;
    for (ULONG i = 1; i < ea.NumAdapters; i++) { KMT_CLOSEADAPTER_ ca = { ea.Adapters[i].hAdapter }; pClose(&ca); }

    KMT_CREATEDEVICE_ cd;
    memset(&cd, 0, sizeof cd);
    cd.hAdapter = ad;
    CHECK(pCDev(&cd) == 0 && cd.hDevice != 0, "D3DKMTCreateDevice");
    if (!cd.hDevice) { KMT_CLOSEADAPTER_ ca = { ad }; pClose(&ca); return; }

    WCHAR name1[1300], name2[1300], name3[1300];
    build_long_name(name1, 1300, L"kmt", L'1');
    build_long_name(name2, 1300, L"kmt", L'2');
    build_long_name(name3, 1300, L"kmt", L'3');

    KMT_CREATESYNC2_ s1, s2;
    memset(&s1, 0, sizeof s1); memset(&s2, 0, sizeof s2);
    s1.hDevice = s2.hDevice = cd.hDevice;
    s1.Info.Type = s2.Info.Type = 5;
    s1.Info.Flags = s2.Info.Flags = 3u; /* Shared | NtSecuritySharing */
    CHECK(pCSync(&s1) == 0 && s1.hSyncObject != 0, "CreateSync2 #1");
    CHECK(pCSync(&s2) == 0 && s2.hSyncObject != 0, "CreateSync2 #2");

    USTR_ u1 = { (USHORT)(wcslen(name1) * 2), (USHORT)((wcslen(name1) + 1) * 2), name1 };
    USTR_ u2 = { (USHORT)(wcslen(name2) * 2), (USHORT)((wcslen(name2) + 1) * 2), name2 };
    USTR_ u3 = { (USHORT)(wcslen(name3) * 2), (USHORT)((wcslen(name3) + 1) * 2), name3 };
    OA_ oa1 = { sizeof(OA_), NULL, &u1, 0x40, NULL, NULL };
    OA_ oa2 = { sizeof(OA_), NULL, &u2, 0x40, NULL, NULL };
    OA_ oa3 = { sizeof(OA_), NULL, &u3, 0x40, NULL, NULL };

    HANDLE h1 = NULL, h2 = NULL;
    LONG st1 = pShare(1, &s1.hSyncObject, &oa1, GENERIC_ALL, &h1);
    LONG st2 = pShare(1, &s2.hSyncObject, &oa2, GENERIC_ALL, &h2);
    CHECK(st1 == 0 && h1 != NULL, "D3DKMTShareObjects >1024-WCHAR name1 st=0x%lx", (unsigned long)st1);
    CHECK(st2 == 0 && h2 != NULL, "D3DKMTShareObjects >1024-WCHAR name2 (same 1200-char prefix) st=0x%lx", (unsigned long)st2);

    KMT_OPENNTHANDLEFROMNAME_ op1 = { GENERIC_ALL, &oa1, NULL };
    LONG sto1 = pOpenNm(&op1);
    CHECK(sto1 == 0 && op1.hNtHandle != NULL, "OpenSyncObjectNtHandleFromName >1024 name1 st=0x%lx", (unsigned long)sto1);
    if (op1.hNtHandle) CloseHandle(op1.hNtHandle);

    KMT_OPENNTHANDLEFROMNAME_ op3 = { GENERIC_ALL, &oa3, NULL };
    LONG sto3 = pOpenNm(&op3);
    CHECK(sto3 == (LONG)0xC0000034L && op3.hNtHandle == NULL,
          "OpenSyncObjectNtHandleFromName absent >1024 name3 st=0x%lx (want OBJECT_NAME_NOT_FOUND)", (unsigned long)sto3);

    if (h1) CloseHandle(h1);
    if (h2) CloseHandle(h2);
    if (s1.hSyncObject) { KMT_DESTROYSYNC_ d = { s1.hSyncObject }; pDSync(&d); }
    if (s2.hSyncObject) { KMT_DESTROYSYNC_ d = { s2.hSyncObject }; pDSync(&d); }
    KMT_DESTROYDEVICE_ dd = { cd.hDevice }; pDDev(&dd);
    KMT_CLOSEADAPTER_ ca = { ad }; pClose(&ca);
}

/* Win32 external semaphore/memory structs matching Vulkan spec */
typedef struct {
    VkStructureType sType;
    const void *pNext;
    const SECURITY_ATTRIBUTES *pAttributes;
    DWORD dwAccess;
    LPCWSTR name;
} VkExportSemWin32_;
typedef struct {
    VkStructureType sType;
    const void *pNext;
    VkSemaphore semaphore;
    VkExternalSemaphoreHandleTypeFlagBits handleType;
} VkSemGetWin32_;
typedef struct {
    VkStructureType sType;
    const void *pNext;
    VkSemaphore semaphore;
    VkSemaphoreImportFlags flags;
    VkExternalSemaphoreHandleTypeFlagBits handleType;
    HANDLE handle;
    LPCWSTR name;
} VkImportSemWin32_;

static VkBool32 VKAPI_PTR dummy_dbg_cb(VkDebugUtilsMessageSeverityFlagBitsEXT s,
                                       VkDebugUtilsMessageTypeFlagsEXT t,
                                       const VkDebugUtilsMessengerCallbackDataEXT *d,
                                       void *u)
{
    (void)s; (void)t; (void)d; (void)u;
    return VK_FALSE;
}

static void test_vulkan_long_name_and_pnext(void)
{
    HMODULE vk = LoadLibraryA("vulkan-1.dll");
    if (!vk) return;
    PFN_vkGetInstanceProcAddr gipa = (PFN_vkGetInstanceProcAddr)(void *)GetProcAddress(vk, "vkGetInstanceProcAddr");
    if (!gipa) { FreeLibrary(vk); return; }
    PFN_vkCreateInstance pCreateInst = (PFN_vkCreateInstance)gipa(VK_NULL_HANDLE, "vkCreateInstance");
    PFN_vkEnumerateInstanceExtensionProperties pEnumExts =
        (PFN_vkEnumerateInstanceExtensionProperties)gipa(VK_NULL_HANDLE, "vkEnumerateInstanceExtensionProperties");
    if (!pCreateInst || !pEnumExts) { FreeLibrary(vk); return; }

    uint32_t ext_n = 0;
    pEnumExts(NULL, &ext_n, NULL);
    int has_dbg = 0;
    if (ext_n > 0) {
        VkExtensionProperties *ep = (VkExtensionProperties *)calloc(ext_n, sizeof *ep);
        if (ep && pEnumExts(NULL, &ext_n, ep) == VK_SUCCESS) {
            for (uint32_t i = 0; i < ext_n; i++)
                if (strcmp(ep[i].extensionName, VK_EXT_DEBUG_UTILS_EXTENSION_NAME) == 0) has_dbg = 1;
        }
        free(ep);
    }

    /* Chain VkDebugUtilsMessengerCreateInfoEXT in vkCreateInstance to cover dbg_utils_copies guard */
    VkDebugUtilsMessengerCreateInfoEXT dbg;
    memset(&dbg, 0, sizeof dbg);
    dbg.sType = VK_STRUCTURE_TYPE_DEBUG_UTILS_MESSENGER_CREATE_INFO_EXT;
    dbg.messageSeverity = VK_DEBUG_UTILS_MESSAGE_SEVERITY_ERROR_BIT_EXT;
    dbg.messageType = VK_DEBUG_UTILS_MESSAGE_TYPE_GENERAL_BIT_EXT;
    dbg.pfnUserCallback = dummy_dbg_cb;

    const char *inst_exts[1] = { VK_EXT_DEBUG_UTILS_EXTENSION_NAME };
    VkApplicationInfo app;
    memset(&app, 0, sizeof app);
    app.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    app.apiVersion = VK_API_VERSION_1_1;
    VkInstanceCreateInfo ici;
    memset(&ici, 0, sizeof ici);
    ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    ici.pNext = has_dbg ? &dbg : NULL;
    ici.pApplicationInfo = &app;
    ici.enabledExtensionCount = has_dbg ? 1u : 0u;
    ici.ppEnabledExtensionNames = has_dbg ? inst_exts : NULL;

    VkInstance inst = VK_NULL_HANDLE;
    if (pCreateInst(&ici, NULL, &inst) != VK_SUCCESS || !inst) { FreeLibrary(vk); return; }

    PFN_vkDestroyInstance pDestroyInst = (PFN_vkDestroyInstance)gipa(inst, "vkDestroyInstance");
    PFN_vkEnumeratePhysicalDevices pEnumPD = (PFN_vkEnumeratePhysicalDevices)gipa(inst, "vkEnumeratePhysicalDevices");
    PFN_vkEnumerateDeviceExtensionProperties pEnumDExts =
        (PFN_vkEnumerateDeviceExtensionProperties)gipa(inst, "vkEnumerateDeviceExtensionProperties");
    PFN_vkCreateDevice pCreateDev = (PFN_vkCreateDevice)gipa(inst, "vkCreateDevice");
    PFN_vkDestroyDevice pDestroyDev = (PFN_vkDestroyDevice)gipa(inst, "vkDestroyDevice");
    PFN_vkGetDeviceProcAddr gdpa = (PFN_vkGetDeviceProcAddr)gipa(inst, "vkGetDeviceProcAddr");
    PFN_vkGetPhysicalDeviceImageFormatProperties2 pImgFmt2 =
        (PFN_vkGetPhysicalDeviceImageFormatProperties2)gipa(inst, "vkGetPhysicalDeviceImageFormatProperties2");

    uint32_t pd_n = 0;
    if (pEnumPD && pEnumPD(inst, &pd_n, NULL) == VK_SUCCESS && pd_n > 0) {
        VkPhysicalDevice *pds = (VkPhysicalDevice *)calloc(pd_n, sizeof *pds);
        if (pds && pEnumPD(inst, &pd_n, pds) == VK_SUCCESS) {
            VkPhysicalDevice pd = pds[0];
            /* Exercise ext_image_format_props2_impl deque guard */
            if (pImgFmt2) {
                VkPhysicalDeviceExternalImageFormatInfo eifi = {
                    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO, NULL,
                    VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
                };
                VkPhysicalDeviceImageFormatInfo2 ifi2 = {
                    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_FORMAT_INFO_2, &eifi,
                    VK_FORMAT_R8G8B8A8_UNORM, VK_IMAGE_TYPE_2D, VK_IMAGE_TILING_OPTIMAL,
                    VK_IMAGE_USAGE_TRANSFER_DST_BIT, 0
                };
                VkExternalImageFormatProperties eifp;
                memset(&eifp, 0, sizeof eifp);
                eifp.sType = VK_STRUCTURE_TYPE_EXTERNAL_IMAGE_FORMAT_PROPERTIES;
                VkImageFormatProperties2 ifp2 = { VK_STRUCTURE_TYPE_IMAGE_FORMAT_PROPERTIES_2, &eifp, { {0,0,0}, 0, 0, 0, 0 } };
                VkResult rf = pImgFmt2(pd, &ifi2, &ifp2);
                CHECK(rf == VK_SUCCESS || rf == VK_ERROR_FORMAT_NOT_SUPPORTED,
                      "vkGetPhysicalDeviceImageFormatProperties2(OPAQUE_WIN32) -> %d", (int)rf);
            }

            uint32_t dn = 0;
            int has_ext_sem = 0, has_ext_mem = 0;
            if (pEnumDExts && pEnumDExts(pd, NULL, &dn, NULL) == VK_SUCCESS && dn > 0) {
                VkExtensionProperties *de = (VkExtensionProperties *)calloc(dn, sizeof *de);
                if (de && pEnumDExts(pd, NULL, &dn, de) == VK_SUCCESS) {
                    for (uint32_t i = 0; i < dn; i++) {
                        if (strcmp(de[i].extensionName, "VK_KHR_external_semaphore_win32") == 0) has_ext_sem = 1;
                        if (strcmp(de[i].extensionName, "VK_KHR_external_memory_win32") == 0) has_ext_mem = 1;
                    }
                }
                free(de);
            }

            if (has_ext_sem && pCreateDev && pDestroyDev && gdpa) {
                const char *dexts[2];
                uint32_t dexts_n = 0;
                dexts[dexts_n++] = "VK_KHR_external_semaphore_win32";
                if (has_ext_mem) dexts[dexts_n++] = "VK_KHR_external_memory_win32";
                float prio = 1.0f;
                VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
                VkDeviceCreateInfo dci;
                memset(&dci, 0, sizeof dci);
                dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
                dci.queueCreateInfoCount = 1;
                dci.pQueueCreateInfos = &qci;
                dci.enabledExtensionCount = dexts_n;
                dci.ppEnabledExtensionNames = dexts;
                VkDevice dev = VK_NULL_HANDLE;
                if (pCreateDev(pd, &dci, NULL, &dev) == VK_SUCCESS && dev) {
                    PFN_vkCreateSemaphore pCSem = (PFN_vkCreateSemaphore)gdpa(dev, "vkCreateSemaphore");
                    PFN_vkDestroySemaphore pDSem = (PFN_vkDestroySemaphore)gdpa(dev, "vkDestroySemaphore");
                    typedef VkResult (VKAPI_PTR *pfn_get_sem)(VkDevice, const VkSemGetWin32_ *, HANDLE *);
                    typedef VkResult (VKAPI_PTR *pfn_imp_sem)(VkDevice, const VkImportSemWin32_ *);
                    pfn_get_sem pGetSem = (pfn_get_sem)gdpa(dev, "vkGetSemaphoreWin32HandleKHR");
                    pfn_imp_sem pImpSem = (pfn_imp_sem)gdpa(dev, "vkImportSemaphoreWin32HandleKHR");
                    if (pCSem && pDSem && pGetSem && pImpSem) {
                        WCHAR vnameA[1300], vnameB[1300];
                        build_long_name(vnameA, 1300, L"vksem", L'A');
                        build_long_name(vnameB, 1300, L"vksem", L'B');

                        VkExportSemWin32_ ew = {
                            (VkStructureType)1000078001, NULL, NULL, GENERIC_ALL, vnameA
                        };
                        VkExportSemaphoreCreateInfo esci = {
                            VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_CREATE_INFO, &ew,
                            VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT
                        };
                        VkSemaphoreCreateInfo sci = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, &esci, 0 };
                        VkSemaphore sem_exp = VK_NULL_HANDLE, sem_imp = VK_NULL_HANDLE;
                        VkResult rc = pCSem(dev, &sci, NULL, &sem_exp);
                        CHECK(rc == VK_SUCCESS && sem_exp != VK_NULL_HANDLE, "vkCreateSemaphore(>1024 Win32 name) -> %d", (int)rc);
                        if (rc == VK_SUCCESS && sem_exp) {
                            VkSemGetWin32_ gi = {
                                (VkStructureType)1000078002, NULL, sem_exp,
                                VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT
                            };
                            HANDLE hsem = NULL;
                            VkResult rg = pGetSem(dev, &gi, &hsem);
                            CHECK(rg == VK_SUCCESS && hsem != NULL, "vkGetSemaphoreWin32HandleKHR(>1024) -> %d", (int)rg);
                            if (rg == VK_SUCCESS && hsem) {
                                VkSemaphoreCreateInfo sci2 = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, NULL, 0 };
                                CHECK(pCSem(dev, &sci2, NULL, &sem_imp) == VK_SUCCESS && sem_imp != VK_NULL_HANDLE,
                                      "vkCreateSemaphore(import target)");
                                if (sem_imp) {
                                    /* Must NOT match vnameB (same first 1200 chars, different char at 1200!) */
                                    VkImportSemWin32_ impB = {
                                        (VkStructureType)1000078000, NULL, sem_imp, 0,
                                        VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT, NULL, vnameB
                                    };
                                    VkResult rb = pImpSem(dev, &impB);
                                    CHECK(rb == VK_ERROR_INVALID_EXTERNAL_HANDLE,
                                          "vkImportSemaphoreWin32HandleKHR(different >1024 suffix) -> %d (want INVALID_EXTERNAL_HANDLE)",
                                          (int)rb);

                                    /* Must match vnameA cleanly */
                                    VkImportSemWin32_ impA = {
                                        (VkStructureType)1000078000, NULL, sem_imp, 0,
                                        VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT, NULL, vnameA
                                    };
                                    VkResult ra = pImpSem(dev, &impA);
                                    CHECK(ra == VK_SUCCESS,
                                          "vkImportSemaphoreWin32HandleKHR(matching >1024 name) -> %d", (int)ra);
                                    pDSem(dev, sem_imp, NULL);
                                }
                                CloseHandle(hsem);
                            }
                            pDSem(dev, sem_exp, NULL);
                        }
                    }
                    pDestroyDev(dev, NULL);
                }
            }
        }
        free(pds);
    }
    if (pDestroyInst) pDestroyInst(inst, NULL);
    FreeLibrary(vk);
}

/* ------------------------------------------------------------------ 4. H73-WSI-04: DirectInput EnumEffectsInFile */
static const GUID kIID_IDirectInput8W_ = { 0xBF798031, 0x483A, 0x4DA2, { 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00 } };
static const GUID kGUID_SysKeyboard_   = { 0x6F1D2B61, 0xD5A0, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
static const GUID kGUID_ConstantForce_ = { 0x13541C20, 0x8E33, 0x11D0, { 0x9A, 0xD0, 0x00, 0xA0, 0xC9, 0xA0, 0x6E, 0x35 } };

typedef struct { int count; DWORD axes_n; DWORD ax0, ax3; LONG dir0, dir3; DWORD spec_sz; } FfeCheckCtx;
static BOOL CALLBACK h73_ffe_cb(LPCDIFILEEFFECT fe, LPVOID ref)
{
    FfeCheckCtx *c = (FfeCheckCtx *)ref;
    c->count++;
    if (fe && fe->lpDiEffect) {
        c->axes_n = fe->lpDiEffect->cAxes;
        if (fe->lpDiEffect->cAxes >= 4 && fe->lpDiEffect->rgdwAxes && fe->lpDiEffect->rglDirection) {
            c->ax0 = fe->lpDiEffect->rgdwAxes[0];
            c->ax3 = fe->lpDiEffect->rgdwAxes[3];
            c->dir0 = fe->lpDiEffect->rglDirection[0];
            c->dir3 = fe->lpDiEffect->rglDirection[3];
        }
        c->spec_sz = fe->lpDiEffect->cbTypeSpecificParams;
    }
    return DIENUM_CONTINUE;
}

static void test_dinput_enum_effects(void)
{
    HMODULE hDi = LoadLibraryA("dinput8.dll");
    CHECK(hDi != NULL, "LoadLibraryA(dinput8.dll)");
    if (!hDi) return;
    typedef HRESULT (WINAPI *fn_di8c)(HINSTANCE, DWORD, REFIID, void **, IUnknown *);
    fn_di8c pDi8c = (fn_di8c)(void *)GetProcAddress(hDi, "DirectInput8Create");
    IDirectInput8W *di = NULL;
    CHECK(pDi8c && pDi8c(GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &kIID_IDirectInput8W_, (void **)&di, NULL) == DI_OK && di,
          "DirectInput8Create");
    if (!di) { FreeLibrary(hDi); return; }

    IDirectInputDevice8W *kb = NULL;
    CHECK(IDirectInput8_CreateDevice(di, &kGUID_SysKeyboard_, &kb, NULL) == DI_OK && kb, "CreateDevice keyboard");
    if (kb) {
        WCHAR tmp[MAX_PATH], fp[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        swprintf(fp, MAX_PATH, L"%ls\\h73_wsi_1440_%lu.ffe", tmp, (unsigned long)GetCurrentProcessId());

        /* 4a. Standard FORC format with 4 axes + dirs + type-specific params */
        DWORD ax[4] = { 0, 4, 8, 12 };
        LONG dir[4] = { 100, -200, 300, -400 };
        DICONSTANTFORCE cf = { 5000 };
        DIEFFECT eff = { sizeof(eff), DIEFF_CARTESIAN | DIEFF_OBJECTOFFSETS, 200000, 0, 10000,
                         DIEB_NOTRIGGER, 0, 4, ax, dir, NULL, sizeof(cf), &cf, 0 };
        DIFILEEFFECT fe;
        memset(&fe, 0, sizeof fe);
        fe.dwSize = sizeof fe;
        fe.GuidEffect = kGUID_ConstantForce_;
        fe.lpDiEffect = &eff;
        strcpy(fe.szFriendlyName, "H73FourAxis");
        CHECK(IDirectInputDevice8_WriteEffectToFile(kb, fp, 1, &fe, 0) == DI_OK, "WriteEffectToFile 4-axis");

        FfeCheckCtx fc;
        memset(&fc, 0, sizeof fc);
        CHECK(IDirectInputDevice8_EnumEffectsInFile(kb, fp, h73_ffe_cb, &fc, 0) == DI_OK, "EnumEffectsInFile FORC");
        CHECK(fc.count == 1 && fc.axes_n == 4 && fc.ax0 == 0 && fc.ax3 == 12 &&
              fc.dir0 == 100 && fc.dir3 == -400 && fc.spec_sz == sizeof(cf),
              "FORC 4-axis mismatch n=%d axes=%lu ax=(%lu,%lu) dir=(%ld,%ld) spec=%lu",
              fc.count, (unsigned long)fc.axes_n, (unsigned long)fc.ax0, (unsigned long)fc.ax3,
              (long)fc.dir0, (long)fc.dir3, (unsigned long)fc.spec_sz);

        /* 4b. Legacy RIFF LIST/efcl -> LIST/eff  with 4 axes + dirs + spec */
        const DWORD data_sz = 56 + 4 * 4 + 4 * 4 + 4;
        BYTE riff[12 + 8 + 4 + 8 + 4 + 8 + 56 + 36];
        memset(riff, 0, sizeof riff);
        memcpy(riff + 0, "RIFF", 4); wr32(riff + 4, (DWORD)(sizeof(riff) - 8)); memcpy(riff + 8, "FORC", 4);
        memcpy(riff + 12, "LIST", 4); wr32(riff + 16, (DWORD)(sizeof(riff) - 20)); memcpy(riff + 20, "efcl", 4);
        memcpy(riff + 24, "LIST", 4); wr32(riff + 28, (DWORD)(sizeof(riff) - 32)); memcpy(riff + 32, "eff ", 4);
        memcpy(riff + 36, "data", 4); wr32(riff + 40, data_sz);
        BYTE *d = riff + 44;
        memcpy(d + 0, &kGUID_ConstantForce_, 16);
        wr32(d + 40, 4); /* cAxes */
        wr32(d + 44, 4); /* cbTypeSpecificParams */
        for (int i = 0; i < 4; i++) wr32(d + 56 + i * 4, ax[i]);
        for (int i = 0; i < 4; i++) wr32(d + 72 + i * 4, (DWORD)dir[i]);
        wr32(d + 88, 7777);
        HANDLE hf = CreateFileW(fp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            WriteFile(hf, riff, sizeof riff, &w, NULL);
            CloseHandle(hf);
            memset(&fc, 0, sizeof fc);
            CHECK(IDirectInputDevice8_EnumEffectsInFile(kb, fp, h73_ffe_cb, &fc, 0) == DI_OK, "EnumEffectsInFile legacy RIFF");
            CHECK(fc.count == 1 && fc.axes_n == 4 && fc.ax3 == 12 && fc.dir3 == -400 && fc.spec_sz == 4,
                  "legacy RIFF 4-axis mismatch n=%d axes=%lu ax3=%lu dir3=%ld spec=%lu",
                  fc.count, (unsigned long)fc.axes_n, (unsigned long)fc.ax3, (long)fc.dir3, (unsigned long)fc.spec_sz);
        }
        DeleteFileW(fp);
        IDirectInputDevice8_Release(kb);
    }
    IDirectInput8_Release(di);
    FreeLibrary(hDi);
}

/* ------------------------------------------------------------------ 5. H73-WSI-P3-1 & P3-2: DirectSound */
typedef struct {
    IDirectSoundBuffer8 *buf;
    volatile LONG running;
    volatile LONG stop;
} DsStressCtx;

static DWORD WINAPI ds_nested_lock_worker(void *arg)
{
    DsStressCtx *ctx = (DsStressCtx *)arg;
    InterlockedExchange(&ctx->running, 1);
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        DWORD play_p = 0, write_p = 0;
        IDirectSoundBuffer8_GetCurrentPosition(ctx->buf, &play_p, &write_p);
        IDirectSoundBuffer8_SetVolume(ctx->buf, -100);
        IDirectSoundBuffer8_SetFX(ctx->buf, 0, NULL, NULL);
    }
    return 0;
}

static BOOL CALLBACK ds_enum_cb(LPGUID g, LPCWSTR desc, LPCWSTR mod, LPVOID ctx)
{
    (void)g; (void)desc; (void)mod;
    (*(int *)ctx)++;
    return TRUE;
}

static void test_dsound_locks_and_formats(void)
{
    HMODULE hDs = LoadLibraryA("dsound.dll");
    CHECK(hDs != NULL, "LoadLibraryA(dsound.dll)");
    if (!hDs) return;

    typedef HRESULT (WINAPI *fn_ds8c)(LPCGUID, LPDIRECTSOUND8 *, LPUNKNOWN);
    typedef HRESULT (WINAPI *fn_enumw)(LPDSENUMCALLBACKW, LPVOID);
    fn_ds8c pCreate = (fn_ds8c)(void *)GetProcAddress(hDs, "DirectSoundCreate8");
    fn_enumw pEnum  = (fn_enumw)(void *)GetProcAddress(hDs, "DirectSoundEnumerateW");
    fn_enumw pCEnum = (fn_enumw)(void *)GetProcAddress(hDs, "DirectSoundCaptureEnumerateW");
    CHECK(pCreate && pEnum && pCEnum, "dsound exports missing");
    if (!pCreate || !pEnum || !pCEnum) { FreeLibrary(hDs); return; }

    int ec = 0, cec = 0;
    CHECK(pEnum(ds_enum_cb, &ec) == DS_OK && ec >= 1, "DirectSoundEnumerateW count=%d", ec);
    CHECK(pCEnum(ds_enum_cb, &cec) == DS_OK, "DirectSoundCaptureEnumerateW count=%d", cec);

    IDirectSound8 *ds = NULL;
    if (pCreate(NULL, &ds, NULL) == DS_OK && ds) {
        CHECK(IDirectSound8_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_PRIORITY) == DS_OK, "SetCooperativeLevel");

        /* P3-2: snapshot_format on WAVE_FORMAT_EXTENSIBLE with faulting 22 extra bytes -> DSERR_INVALIDPARAM */
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (pages) {
            DWORD oldp = 0;
            VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
            WAVEFORMATEX *badw = (WAVEFORMATEX *)(pages + 4096 - sizeof(WAVEFORMATEX));
            memset(badw, 0, sizeof(*badw));
            badw->wFormatTag = WAVE_FORMAT_EXTENSIBLE;
            badw->nChannels = 2;
            badw->nSamplesPerSec = 48000;
            badw->wBitsPerSample = 16;
            badw->nBlockAlign = 4;
            badw->nAvgBytesPerSec = 192000;
            badw->cbSize = 22;
            DSBUFFERDESC bd;
            memset(&bd, 0, sizeof bd);
            bd.dwSize = sizeof bd;
            bd.dwBufferBytes = 4096;
            bd.lpwfxFormat = badw;
            IDirectSoundBuffer *b_bad = NULL;
            HRESULT hr = IDirectSound8_CreateSoundBuffer(ds, &bd, &b_bad, NULL);
            CHECK(hr == DSERR_INVALIDPARAM && b_bad == NULL,
                  "CreateSoundBuffer(faulting extensible extra) hr=0x%lx", (unsigned long)hr);
            if (b_bad) IDirectSoundBuffer_Release(b_bad);
            VirtualFree(pages, 0, MEM_RELEASE);
        }

        /* P3-1: Nested fx_lock -> DsLock under SuspendThread stress */
        WAVEFORMATEX pcm = { WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0 };
        DSBUFFERDESC bd;
        memset(&bd, 0, sizeof bd);
        bd.dwSize = sizeof bd;
        bd.dwFlags = DSBCAPS_CTRLFX | DSBCAPS_CTRLVOLUME | DSBCAPS_GLOBALFOCUS;
        bd.dwBufferBytes = 19200;
        bd.lpwfxFormat = &pcm;
        IDirectSoundBuffer *b1 = NULL;
        IDirectSoundBuffer8 *b8 = NULL;
        if (IDirectSound8_CreateSoundBuffer(ds, &bd, &b1, NULL) == DS_OK && b1) {
            if (IDirectSoundBuffer_QueryInterface(b1, &IID_IDirectSoundBuffer8, (void **)&b8) == DS_OK && b8) {
                DsStressCtx sctx = { b8, 0, 0 };
                HANDLE th = CreateThread(NULL, 0, ds_nested_lock_worker, &sctx, 0, NULL);
                CHECK(th != NULL, "CreateThread ds_nested_lock_worker");
                if (th) {
                    while (!InterlockedCompareExchange(&sctx.running, 0, 0)) Sleep(1);
                    DWORD t0 = GetTickCount();
                    for (int i = 0; i < 60; i++) {
                        DWORD sc = SuspendThread(th);
                        CHECK(sc != (DWORD)-1, "SuspendThread iter %d", i);
                        if (sc != (DWORD)-1) {
                            /* Contend on DsLock from main thread while worker is suspended */
                            DWORD pp = 0, wp = 0;
                            IDirectSoundBuffer8_GetCurrentPosition(b8, &pp, &wp);
                            ResumeThread(th);
                        }
                        if ((i & 7) == 0) Sleep(1);
                    }
                    DWORD elapsed = GetTickCount() - t0;
                    CHECK(elapsed < 4000, "DsLock SuspendThread 60 rounds stalled: %lu ms", (unsigned long)elapsed);
                    InterlockedExchange(&sctx.stop, 1);
                    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "ds_nested_lock_worker join");
                    CloseHandle(th);
                }
                IDirectSoundBuffer8_Release(b8);
            }
            IDirectSoundBuffer_Release(b1);
        }
        IDirectSound8_Release(ds);
    }
    FreeLibrary(hDs);
}

int main(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx");
    test_winmm_snapshot_fmt();
    test_winmm_wave_done();
    test_d3dkmt_long_name();
    test_vulkan_long_name_and_pnext();
    test_dinput_enum_effects();
    test_dsound_locks_and_formats();
    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_H73_P1_WSI_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H73_P1_WSI_1440 OK\n");
    return 0;
}

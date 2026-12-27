/*
 * End-to-end regression & contract test for Remaining Graphical Handoffs Wave:
 *   - S148-OPEN-20 (src/d3dkmt.cpp): D3DKMTOpenAdapterFromLuid unknown/zero LUID -> STATUS_INVALID_PARAMETER (0xC000000D).
 *   - H-14 (src/d3dkmt.cpp): Wine/DXVK D3DKMTEscape(Type=0x80000001, 16B RECT, hContext=HWND) validation & acceptance.
 *   - H-8 (src/d3dkmt.cpp, src/vulkan.cpp, src/opengl.cpp): Native D3DKMT monitored fence <-> Vulkan timeline semaphore
 *     bidirectional synchronization (CPU signal/wait, async thread unblock, vkQueueSubmit/vkQueueSubmit2 GPU signal,
 *     cross-process global KMT sync open & signal, and dead-handle rejection).
 *   - H-11 (src/dcomp.cpp): DCompositionCreateSurfaceHandle + IDXGIFactoryMedia::CreateSwapChainForCompositionSurfaceHandle
 *     + CreateSurfaceFromHandle end-to-end visual composition (composed pixel readback via TitaniaDcompTest).
 *   - H-12 (src/mf_ext.cpp): MFCreateStagingSurfaceWrapper backed by real ID3D11Texture2D (Lock2D GPU->CPU readback
 *     and CPU->GPU upload round-trip).
 *   - H-13 (src/dwmapi_ext.cpp): DwmpDxGetWindowSharedSurface returning real DXGI/D3DKMT shared resource handle
 *     openable via D3DKMTQueryResourceInfo and ID3D11Device::OpenSharedResource, plus redirection update bump.
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <d3d11.h>
#include <dxgi1_2.h>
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

#ifndef NTSTATUS
typedef LONG NTSTATUS;
#endif
#define ST_SUCCESS           ((NTSTATUS)0x00000000L)
#define ST_INVALID_PARAMETER ((NTSTATUS)0xC000000DL)

typedef NTSTATUS (WINAPI *kmt_fn_t)(void *);
typedef NTSTATUS (WINAPI *kmt_share_t)(UINT, const UINT *, const void *, UINT, HANDLE *);

static kmt_fn_t kmt_proc(const char *name)
{
    HMODULE g = GetModuleHandleA("gdi32.dll");
    if (!g) g = LoadLibraryA("gdi32.dll");
    return g ? (kmt_fn_t)(void *)GetProcAddress(g, name) : NULL;
}

/* ---- D3DKMT ABI structs (x64 & i386 exact) ---- */
typedef struct {
    UINT hAdapter;
    LUID AdapterLuid;
    UINT NumOfSources;
    BOOL bPresentMoveRegionsPreferred;
} KMT_ADAPTERINFO_;
typedef struct {
    ULONG NumAdapters;
    KMT_ADAPTERINFO_ *pAdapters;
} KMT_ENUMADAPTERS2_;
typedef struct {
    LUID AdapterLuid;
    UINT hAdapter;
} KMT_OPENADAPTERFROMLUID_;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER_;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags;
    UINT hDevice;
    void *pCommandBuffer;
    UINT CommandBufferSize;
    void *pAllocationList;
    UINT AllocationListSize;
    void *pPatchLocationList;
    UINT PatchLocationListSize;
} KMT_CREATEDEVICE_;
typedef struct { UINT hDevice; } KMT_DESTROYDEVICE_;
typedef struct {
    UINT Type;
    UINT Flags;
    union {
        struct {
            DECLSPEC_ALIGN(8) UINT64 InitialFenceValue;
            void *FenceValueCPUVirtualAddress;
            DECLSPEC_ALIGN(8) UINT64 FenceValueGPUVirtualAddress;
            UINT EngineAffinity;
        } MonitoredFence;
        DECLSPEC_ALIGN(8) UINT64 Reserved[8];
    };
    UINT SharedHandle;
} KMT_SYNCINFO2_;
typedef struct {
    UINT hDevice;
    DECLSPEC_ALIGN(8) KMT_SYNCINFO2_ Info;
    UINT hSyncObject;
} KMT_CREATESYNC2_;
C_ASSERT(sizeof(KMT_CREATESYNC2_) == 96);
typedef struct { UINT hSyncObject; } KMT_DESTROYSYNC_;
typedef struct {
    UINT hSharedHandle;
    UINT hSyncObject;
    DECLSPEC_ALIGN(8) UINT64 Reserved[8];
} KMT_OPENSYNC_;
C_ASSERT(sizeof(KMT_OPENSYNC_) == 72);
typedef struct {
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    UINT Flags;
} KMT_SIGNALCPU_;
typedef struct {
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    HANDLE hAsyncEvent;
    UINT Flags;
} KMT_WAITCPU_;
typedef struct {
    UINT hAdapter;
    UINT hDevice;
    UINT Type;
    UINT Flags;
    void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT hContext;
} KMT_ESCAPE_;
typedef struct {
    UINT hDevice;
    UINT hGlobalShare;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    UINT TotalPrivateDriverDataSize;
    UINT ResourcePrivateDriverDataSize;
    UINT NumAllocations;
} KMT_QUERYRESINFO_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    void *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} KMT_OBJATTR_;

/* ---- Minimal Vulkan definitions for H-8 ---- */
typedef struct VkInstance_T *VkInstance;
typedef struct VkPhysicalDevice_T *VkPhysicalDevice;
typedef struct VkDevice_T *VkDevice;
typedef struct VkQueue_T *VkQueue;
typedef uint64_t VkSemaphore;
typedef uint64_t VkFence;
typedef int32_t VkResult;
typedef uint32_t VkFlags;
#define VK_SUCCESS 0
#define VK_TIMEOUT 2
#define VK_STRUCTURE_TYPE_APPLICATION_INFO 0
#define VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO 1
#define VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO 2
#define VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO 3
#define VK_STRUCTURE_TYPE_SUBMIT_INFO 4
#define VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO 9
#define VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO 1000207002
#define VK_STRUCTURE_TYPE_TIMELINE_SEMAPHORE_SUBMIT_INFO 1000207003
#define VK_STRUCTURE_TYPE_SEMAPHORE_WAIT_INFO 1000207004
#define VK_STRUCTURE_TYPE_SEMAPHORE_SIGNAL_INFO 1000207005
#define VK_STRUCTURE_TYPE_IMPORT_SEMAPHORE_WIN32_HANDLE_INFO_KHR 1000078000
#define VK_STRUCTURE_TYPE_SEMAPHORE_SUBMIT_INFO 1000314004
#define VK_STRUCTURE_TYPE_SUBMIT_INFO_2 1000314006
#define VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TIMELINE_SEMAPHORE_FEATURES 1000207000
#define VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SYNCHRONIZATION_2_FEATURES 1000314002
#define VK_SEMAPHORE_TYPE_TIMELINE 1
#define VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT 0x00000004
#define VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_D3D12_FENCE_BIT 0x00000008
#define VK_API_VERSION_1_3 ((1u << 22) | (3u << 12))

typedef struct { int sType; const void *pNext; const char *pApp; uint32_t appV; const char *pEng; uint32_t engV; uint32_t apiVersion; } VkApplicationInfo_;
typedef struct { int sType; const void *pNext; VkFlags flags; const VkApplicationInfo_ *pAppInfo; uint32_t enabledLayerCount; const char *const *ppLayers; uint32_t enabledExtCount; const char *const *ppExts; } VkInstanceCreateInfo_;
typedef struct { int sType; const void *pNext; VkFlags flags; uint32_t queueFamilyIndex; uint32_t queueCount; const float *pQueuePriorities; } VkDeviceQueueCreateInfo_;
typedef struct { int sType; const void *pNext; VkFlags flags; uint32_t queueCreateInfoCount; const VkDeviceQueueCreateInfo_ *pQueueCreateInfos; uint32_t enabledLayerCount; const char *const *ppLayers; uint32_t enabledExtCount; const char *const *ppExts; const void *pEnabledFeatures; } VkDeviceCreateInfo_;
typedef struct { int sType; void *pNext; uint32_t timelineSemaphore; } VkPhysicalDeviceTimelineSemaphoreFeatures_;
typedef struct { int sType; void *pNext; uint32_t synchronization2; } VkPhysicalDeviceSync2Features_;
typedef struct { int sType; const void *pNext; VkFlags flags; } VkSemaphoreCreateInfo_;
typedef struct { int sType; const void *pNext; int semaphoreType; DECLSPEC_ALIGN(8) uint64_t initialValue; } VkSemaphoreTypeCreateInfo_;
typedef struct { int sType; const void *pNext; DECLSPEC_ALIGN(8) VkSemaphore semaphore; VkFlags flags; int handleType; HANDLE handle; const WCHAR *name; } VkImportSemaphoreWin32HandleInfoKHR_;
typedef struct { int sType; const void *pNext; VkFlags flags; uint32_t semaphoreCount; const VkSemaphore *pSemaphores; const uint64_t *pValues; } VkSemaphoreWaitInfo_;
typedef struct { int sType; const void *pNext; DECLSPEC_ALIGN(8) VkSemaphore semaphore; DECLSPEC_ALIGN(8) uint64_t value; } VkSemaphoreSignalInfo_;
typedef struct { int sType; const void *pNext; uint32_t waitValCount; const uint64_t *pWaitVals; uint32_t sigValCount; const uint64_t *pSigVals; } VkTimelineSemaphoreSubmitInfo_;
typedef struct { int sType; const void *pNext; uint32_t waitSemCount; const VkSemaphore *pWaitSems; const uint32_t *pWaitDstStageMask; uint32_t cmdBufCount; const void *pCmdBufs; uint32_t sigSemCount; const VkSemaphore *pSigSems; } VkSubmitInfo_;
typedef struct { int sType; const void *pNext; DECLSPEC_ALIGN(8) VkSemaphore semaphore; DECLSPEC_ALIGN(8) uint64_t value; DECLSPEC_ALIGN(8) uint64_t stageMask; uint32_t deviceIndex; } VkSemaphoreSubmitInfo_;
typedef struct { int sType; const void *pNext; VkFlags flags; uint32_t waitSemCount; const VkSemaphoreSubmitInfo_ *pWaitSems; uint32_t cmdBufCount; const void *pCmdBufs; uint32_t sigSemCount; const VkSemaphoreSubmitInfo_ *pSigSems; } VkSubmitInfo2_;

typedef void (WINAPI *PFN_vkVoid)(void);
typedef PFN_vkVoid (WINAPI *PFN_vkGIPA)(VkInstance, const char *);
typedef PFN_vkVoid (WINAPI *PFN_vkGDPA)(VkDevice, const char *);
typedef VkResult (WINAPI *PFN_vkCreateInst)(const VkInstanceCreateInfo_ *, const void *, VkInstance *);
typedef void (WINAPI *PFN_vkDestroyInst)(VkInstance, const void *);
typedef VkResult (WINAPI *PFN_vkEnumPhys)(VkInstance, uint32_t *, VkPhysicalDevice *);
typedef VkResult (WINAPI *PFN_vkCreateDev)(VkPhysicalDevice, const VkDeviceCreateInfo_ *, const void *, VkDevice *);
typedef void (WINAPI *PFN_vkDestroyDev)(VkDevice, const void *);
typedef void (WINAPI *PFN_vkGetQ)(VkDevice, uint32_t, uint32_t, VkQueue *);
typedef VkResult (WINAPI *PFN_vkCreateSem)(VkDevice, const VkSemaphoreCreateInfo_ *, const void *, VkSemaphore *);
typedef void (WINAPI *PFN_vkDestroySem)(VkDevice, VkSemaphore, const void *);
typedef VkResult (WINAPI *PFN_vkImpSemWin32)(VkDevice, const VkImportSemaphoreWin32HandleInfoKHR_ *);
typedef VkResult (WINAPI *PFN_vkGetSemVal)(VkDevice, VkSemaphore, uint64_t *);
typedef VkResult (WINAPI *PFN_vkSigSem)(VkDevice, const VkSemaphoreSignalInfo_ *);
typedef VkResult (WINAPI *PFN_vkWaitSems)(VkDevice, const VkSemaphoreWaitInfo_ *, uint64_t);
typedef VkResult (WINAPI *PFN_vkQSubmit)(VkQueue, uint32_t, const VkSubmitInfo_ *, VkFence);
typedef VkResult (WINAPI *PFN_vkQSubmit2)(VkQueue, uint32_t, const VkSubmitInfo2_ *, VkFence);
typedef VkResult (WINAPI *PFN_vkQWaitIdle)(VkQueue);

/* ---- Minimal DComp + IDXGIFactoryMedia COM definitions for H-11 ---- */
static const GUID kIID_IDXGIFactoryMedia = { 0x41e7d1f2, 0xa591, 0x4f7b, { 0xa2, 0xe5, 0xfa, 0x9c, 0x84, 0x3e, 0x1c, 0x12 } };
static const GUID kIID_IDCompDesktopDev  = { 0x5f4633fe, 0x1e08, 0x4cb8, { 0x8c, 0x75, 0xce, 0x24, 0x33, 0x3f, 0x56, 0x02 } };

typedef struct T_FactoryMedia T_FactoryMedia;
typedef struct {
    HRESULT (WINAPI *QI)(T_FactoryMedia *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_FactoryMedia *);
    ULONG   (WINAPI *Release)(T_FactoryMedia *);
    HRESULT (WINAPI *CreateSwapChainForCompositionSurfaceHandle)(T_FactoryMedia *, IUnknown *, HANDLE, const DXGI_SWAP_CHAIN_DESC1 *, IDXGIOutput *, IDXGISwapChain1 **);
    HRESULT (WINAPI *CreateDecodeSwapChainForCompositionSurfaceHandle)(T_FactoryMedia *, IUnknown *, HANDLE, const void *, IUnknown *, IDXGIOutput *, void **);
} T_FactoryMediaVtbl;
struct T_FactoryMedia { const T_FactoryMediaVtbl *lpVtbl; };

typedef struct T_DCompDev T_DCompDev;
typedef struct T_DCompTarget T_DCompTarget;
typedef struct T_DCompVisual T_DCompVisual;
typedef struct {
    HRESULT (WINAPI *QI)(T_DCompDev *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_DCompDev *);
    ULONG   (WINAPI *Release)(T_DCompDev *);
    HRESULT (WINAPI *Commit)(T_DCompDev *);
    HRESULT (WINAPI *WaitForCommitCompletion)(T_DCompDev *);
    HRESULT (WINAPI *GetFrameStatistics)(T_DCompDev *, void *);
    HRESULT (WINAPI *CreateVisual)(T_DCompDev *, T_DCompVisual **);
    HRESULT (WINAPI *CreateSurfaceFactory)(T_DCompDev *, IUnknown *, void **);
    HRESULT (WINAPI *CreateSurface)(T_DCompDev *, UINT, UINT, DXGI_FORMAT, UINT, void **);
    HRESULT (WINAPI *CreateVirtualSurface)(T_DCompDev *, UINT, UINT, DXGI_FORMAT, UINT, void **);
    HRESULT (WINAPI *CreateTranslateTransform)(T_DCompDev *, void **);
    HRESULT (WINAPI *CreateScaleTransform)(T_DCompDev *, void **);
    HRESULT (WINAPI *CreateRotateTransform)(T_DCompDev *, void **);
    HRESULT (WINAPI *CreateSkewTransform)(T_DCompDev *, void **);
    HRESULT (WINAPI *CreateMatrixTransform)(T_DCompDev *, void **);
    HRESULT (WINAPI *CreateTransformGroup)(T_DCompDev *, void **, UINT, void **);
    HRESULT (WINAPI *CreateTranslateTransform3D)(T_DCompDev *, void **);
    HRESULT (WINAPI *CreateScaleTransform3D)(T_DCompDev *, void **);
    HRESULT (WINAPI *CreateRotateTransform3D)(T_DCompDev *, void **);
    HRESULT (WINAPI *CreateMatrixTransform3D)(T_DCompDev *, void **);
    HRESULT (WINAPI *CreateTransform3DGroup)(T_DCompDev *, void **, UINT, void **);
    HRESULT (WINAPI *CreateEffectGroup)(T_DCompDev *, void **);
    HRESULT (WINAPI *CreateRectangleClip)(T_DCompDev *, void **);
    HRESULT (WINAPI *CreateAnimation)(T_DCompDev *, void **);
    HRESULT (WINAPI *CreateTargetForHwnd)(T_DCompDev *, HWND, BOOL, T_DCompTarget **);
    HRESULT (WINAPI *CreateSurfaceFromHandle)(T_DCompDev *, HANDLE, IUnknown **);
} T_DCompDevVtbl;
struct T_DCompDev { const T_DCompDevVtbl *lpVtbl; };
typedef struct {
    HRESULT (WINAPI *QI)(T_DCompTarget *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_DCompTarget *);
    ULONG   (WINAPI *Release)(T_DCompTarget *);
    HRESULT (WINAPI *SetRoot)(T_DCompTarget *, T_DCompVisual *);
} T_DCompTargetVtbl;
struct T_DCompTarget { const T_DCompTargetVtbl *lpVtbl; };
typedef struct {
    HRESULT (WINAPI *QI)(T_DCompVisual *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_DCompVisual *);
    ULONG   (WINAPI *Release)(T_DCompVisual *);
    void *pad[12];
    HRESULT (WINAPI *SetContent)(T_DCompVisual *, IUnknown *);
} T_DCompVisualVtbl;
struct T_DCompVisual { const T_DCompVisualVtbl *lpVtbl; };

/* ---- Minimal MF COM interfaces for H-12 ---- */
static const GUID kIID_IMFMediaBuffer = { 0x045fa593, 0x8799, 0x42b8, { 0xbc, 0x8d, 0x89, 0x68, 0xc6, 0x45, 0x35, 0x07 } };
static const GUID kIID_IMF2DBuffer    = { 0x7dc9d5f9, 0x9ed9, 0x44ec, { 0x9b, 0xbf, 0x06, 0x00, 0xbb, 0x58, 0x9f, 0xbb } };
static const GUID kIID_IMFDXGIBuffer  = { 0xe7174cfa, 0x1c9e, 0x48b1, { 0x88, 0x66, 0x62, 0x62, 0x26, 0xbf, 0xc2, 0x58 } };

typedef struct T_MFMediaBuffer T_MFMediaBuffer;
typedef struct {
    HRESULT (WINAPI *QI)(T_MFMediaBuffer *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_MFMediaBuffer *);
    ULONG   (WINAPI *Release)(T_MFMediaBuffer *);
    HRESULT (WINAPI *Lock)(T_MFMediaBuffer *, BYTE **, DWORD *, DWORD *);
    HRESULT (WINAPI *Unlock)(T_MFMediaBuffer *);
    HRESULT (WINAPI *GetCurrentLength)(T_MFMediaBuffer *, DWORD *);
    HRESULT (WINAPI *SetCurrentLength)(T_MFMediaBuffer *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(T_MFMediaBuffer *, DWORD *);
} T_MFMediaBufferVtbl;
struct T_MFMediaBuffer { const T_MFMediaBufferVtbl *lpVtbl; };

typedef struct T_MF2DBuffer T_MF2DBuffer;
typedef struct {
    HRESULT (WINAPI *QI)(T_MF2DBuffer *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_MF2DBuffer *);
    ULONG   (WINAPI *Release)(T_MF2DBuffer *);
    HRESULT (WINAPI *Lock2D)(T_MF2DBuffer *, BYTE **, LONG *);
    HRESULT (WINAPI *Unlock2D)(T_MF2DBuffer *);
    HRESULT (WINAPI *GetScanline0AndPitch)(T_MF2DBuffer *, BYTE **, LONG *);
    HRESULT (WINAPI *IsContiguousFormat)(T_MF2DBuffer *, BOOL *);
    HRESULT (WINAPI *GetContiguousLength)(T_MF2DBuffer *, DWORD *);
    HRESULT (WINAPI *ContiguousCopyTo)(T_MF2DBuffer *, BYTE *, DWORD);
    HRESULT (WINAPI *ContiguousCopyFrom)(T_MF2DBuffer *, const BYTE *, DWORD);
} T_MF2DBufferVtbl;
struct T_MF2DBuffer { const T_MF2DBufferVtbl *lpVtbl; };

typedef struct T_MFDXGIBuffer T_MFDXGIBuffer;
typedef struct {
    HRESULT (WINAPI *QI)(T_MFDXGIBuffer *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_MFDXGIBuffer *);
    ULONG   (WINAPI *Release)(T_MFDXGIBuffer *);
    HRESULT (WINAPI *GetResource)(T_MFDXGIBuffer *, REFIID, void **);
    HRESULT (WINAPI *GetSubresourceIndex)(T_MFDXGIBuffer *, UINT *);
} T_MFDXGIBufferVtbl;
struct T_MFDXGIBuffer { const T_MFDXGIBufferVtbl *lpVtbl; };

/* ---- Vulkan helper context ---- */
typedef struct {
    HMODULE mod;
    VkInstance inst;
    VkPhysicalDevice pdev;
    VkDevice dev;
    VkQueue queue;
    PFN_vkDestroyInst DestroyInstance;
    PFN_vkDestroyDev DestroyDevice;
    PFN_vkCreateSem CreateSemaphore;
    PFN_vkDestroySem DestroySemaphore;
    PFN_vkImpSemWin32 ImportSemaphoreWin32;
    PFN_vkGetSemVal GetSemVal;
    PFN_vkSigSem SignalSem;
    PFN_vkWaitSems WaitSems;
    PFN_vkQSubmit QueueSubmit;
    PFN_vkQSubmit2 QueueSubmit2;
    PFN_vkQWaitIdle QueueWaitIdle;
} VkCtx;

static int vk_init(VkCtx *v)
{
    memset(v, 0, sizeof *v);
    v->mod = LoadLibraryA("vulkan-1.dll");
    if (!v->mod) return 0;
    PFN_vkGIPA gipa = (PFN_vkGIPA)(void *)GetProcAddress(v->mod, "vkGetInstanceProcAddr");
    if (!gipa) return 0;
    PFN_vkCreateInst ci = (PFN_vkCreateInst)gipa(NULL, "vkCreateInstance");
    if (!ci) return 0;
    VkApplicationInfo_ ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "t1440", 1, "t", 1, VK_API_VERSION_1_3 };
    VkInstanceCreateInfo_ ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 0, NULL };
    if (ci(&ici, NULL, &v->inst) != VK_SUCCESS || !v->inst) return 0;
    v->DestroyInstance = (PFN_vkDestroyInst)gipa(v->inst, "vkDestroyInstance");
    PFN_vkEnumPhys ep = (PFN_vkEnumPhys)gipa(v->inst, "vkEnumeratePhysicalDevices");
    PFN_vkCreateDev cd = (PFN_vkCreateDev)gipa(v->inst, "vkCreateDevice");
    PFN_vkGDPA gdpa = (PFN_vkGDPA)gipa(v->inst, "vkGetDeviceProcAddr");
    uint32_t n = 1;
    if (!ep || ep(v->inst, &n, &v->pdev) < 0 || !n || !cd || !gdpa) return 0;
    float prio = 1.0f;
    VkDeviceQueueCreateInfo_ qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
    VkPhysicalDeviceSync2Features_ s2f = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SYNCHRONIZATION_2_FEATURES, NULL, 1 };
    VkPhysicalDeviceTimelineSemaphoreFeatures_ tlf = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TIMELINE_SEMAPHORE_FEATURES, &s2f, 1 };
    const char *exts[] = { "VK_KHR_external_semaphore_win32" };
    VkDeviceCreateInfo_ dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, &tlf, 0, 1, &qci, 0, NULL, 1, exts, NULL };
    if (cd(v->pdev, &dci, NULL, &v->dev) != VK_SUCCESS || !v->dev) return 0;
    v->DestroyDevice = (PFN_vkDestroyDev)gdpa(v->dev, "vkDestroyDevice");
    PFN_vkGetQ gq = (PFN_vkGetQ)gdpa(v->dev, "vkGetDeviceQueue");
    if (gq) gq(v->dev, 0, 0, &v->queue);
    v->CreateSemaphore = (PFN_vkCreateSem)gdpa(v->dev, "vkCreateSemaphore");
    v->DestroySemaphore = (PFN_vkDestroySem)gdpa(v->dev, "vkDestroySemaphore");
    v->ImportSemaphoreWin32 = (PFN_vkImpSemWin32)gdpa(v->dev, "vkImportSemaphoreWin32HandleKHR");
    v->GetSemVal = (PFN_vkGetSemVal)gdpa(v->dev, "vkGetSemaphoreCounterValue");
    v->SignalSem = (PFN_vkSigSem)gdpa(v->dev, "vkSignalSemaphore");
    v->WaitSems = (PFN_vkWaitSems)gdpa(v->dev, "vkWaitSemaphores");
    v->QueueSubmit = (PFN_vkQSubmit)gdpa(v->dev, "vkQueueSubmit");
    v->QueueSubmit2 = (PFN_vkQSubmit2)gdpa(v->dev, "vkQueueSubmit2");
    v->QueueWaitIdle = (PFN_vkQWaitIdle)gdpa(v->dev, "vkQueueWaitIdle");
    return v->CreateSemaphore && v->ImportSemaphoreWin32 && v->GetSemVal && v->SignalSem && v->WaitSems && v->QueueSubmit;
}

static void vk_fini(VkCtx *v)
{
    if (v->dev && v->DestroyDevice) v->DestroyDevice(v->dev, NULL);
    if (v->inst && v->DestroyInstance) v->DestroyInstance(v->inst, NULL);
    if (v->mod) FreeLibrary(v->mod);
}

/* ---- Child process for H-8 cross-process global KMT sync ---- */
static int run_child_gsync(UINT hShared)
{
    kmt_fn_t pOpenSync = kmt_proc("D3DKMTOpenSynchronizationObject");
    kmt_fn_t pDestSync = kmt_proc("D3DKMTDestroySynchronizationObject");
    CHECK(pOpenSync && pDestSync, "child: resolve KMT sync procs");
    if (!pOpenSync || !pDestSync) return 1;

    KMT_OPENSYNC_ os;
    memset(&os, 0, sizeof os);
    os.hSharedHandle = hShared;
    NTSTATUS st = pOpenSync(&os);
    CHECK(st == ST_SUCCESS && os.hSyncObject != 0, "child: D3DKMTOpenSynchronizationObject st=0x%lx h=%u", (unsigned long)st, os.hSyncObject);
    if (st != ST_SUCCESS) return 1;

    VkCtx v;
    if (vk_init(&v)) {
        VkSemaphoreTypeCreateInfo_ tci = { VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO, NULL, VK_SEMAPHORE_TYPE_TIMELINE, 0 };
        VkSemaphoreCreateInfo_ sci = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, &tci, 0 };
        VkSemaphore sem = 0;
        CHECK(v.CreateSemaphore(v.dev, &sci, NULL, &sem) == VK_SUCCESS && sem != 0, "child: vkCreateSemaphore");
        VkImportSemaphoreWin32HandleInfoKHR_ imp = {
            VK_STRUCTURE_TYPE_IMPORT_SEMAPHORE_WIN32_HANDLE_INFO_KHR, NULL, sem, 0,
            VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT, (HANDLE)(uintptr_t)hShared, NULL
        };
        CHECK(v.ImportSemaphoreWin32(v.dev, &imp) == VK_SUCCESS, "child: vkImportSemaphoreWin32(KMT)");
        uint64_t val = 0;
        CHECK(v.GetSemVal(v.dev, sem, &val) == VK_SUCCESS && val == 5, "child: initial counter=%llu (expect 5)", (unsigned long long)val);
        /* R1 #1 regression: timeline semaphore created WITHOUT export info and imported via OPAQUE_WIN32_KMT_BIT
         * must preserve is_timeline=true across vkQueueSubmit / vkQueueSubmit2 (values 55 and 77, NOT 1). */
        if (v.queue) {
            uint64_t wv = 5, sv = 55;
            uint32_t stage = 0x00010000u;
            VkTimelineSemaphoreSubmitInfo_ tl = { VK_STRUCTURE_TYPE_TIMELINE_SEMAPHORE_SUBMIT_INFO, NULL, 1, &wv, 1, &sv };
            VkSubmitInfo_ sub = { VK_STRUCTURE_TYPE_SUBMIT_INFO, &tl, 1, &sem, &stage, 0, NULL, 1, &sem };
            CHECK(v.QueueSubmit(v.queue, 1, &sub, 0) == VK_SUCCESS, "child: vkQueueSubmit(KMT timeline 5->55)");
            uint64_t wait55 = 55;
            VkSemaphoreWaitInfo_ wi55 = { VK_STRUCTURE_TYPE_SEMAPHORE_WAIT_INFO, NULL, 0, 1, &sem, &wait55 };
            CHECK(v.WaitSems(v.dev, &wi55, 2000000000ull) == VK_SUCCESS, "child: wait(55) after KMT vkQueueSubmit");
            CHECK(v.GetSemVal(v.dev, sem, &val) == VK_SUCCESS && val == 55, "child: counter after KMT vkQueueSubmit=%llu (expect 55)", (unsigned long long)val);
            if (v.QueueSubmit2) {
                VkSemaphoreSubmitInfo_ wsi = { VK_STRUCTURE_TYPE_SEMAPHORE_SUBMIT_INFO, NULL, sem, 55, 0x00010000ull, 0 };
                VkSemaphoreSubmitInfo_ ssi = { VK_STRUCTURE_TYPE_SEMAPHORE_SUBMIT_INFO, NULL, sem, 77, 0x00010000ull, 0 };
                VkSubmitInfo2_ sub2 = { VK_STRUCTURE_TYPE_SUBMIT_INFO_2, NULL, 0, 1, &wsi, 0, NULL, 1, &ssi };
                CHECK(v.QueueSubmit2(v.queue, 1, &sub2, 0) == VK_SUCCESS, "child: vkQueueSubmit2(KMT timeline 55->77)");
                uint64_t wait77 = 77;
                VkSemaphoreWaitInfo_ wi77 = { VK_STRUCTURE_TYPE_SEMAPHORE_WAIT_INFO, NULL, 0, 1, &sem, &wait77 };
                CHECK(v.WaitSems(v.dev, &wi77, 2000000000ull) == VK_SUCCESS, "child: wait(77) after KMT vkQueueSubmit2");
            } else {
                VkSemaphoreSignalInfo_ sig = { VK_STRUCTURE_TYPE_SEMAPHORE_SIGNAL_INFO, NULL, sem, 77 };
                CHECK(v.SignalSem(v.dev, &sig) == VK_SUCCESS, "child: vkSignalSemaphore(77)");
            }
        } else {
            VkSemaphoreSignalInfo_ sig = { VK_STRUCTURE_TYPE_SEMAPHORE_SIGNAL_INFO, NULL, sem, 77 };
            CHECK(v.SignalSem(v.dev, &sig) == VK_SUCCESS, "child: vkSignalSemaphore(77)");
        }
        v.DestroySemaphore(v.dev, sem, NULL);
    }
    vk_fini(&v);

    KMT_DESTROYSYNC_ ds = { os.hSyncObject };
    pDestSync(&ds);
    return g_fail ? 1 : 0;
}

/* ---- 1. S148-OPEN-20 + H-14 ---- */
static void test_d3dkmt_luid_and_escape(UINT *out_adapter, UINT *out_device)
{
    kmt_fn_t pEnum2 = kmt_proc("D3DKMTEnumAdapters2");
    kmt_fn_t pOpenLuid = kmt_proc("D3DKMTOpenAdapterFromLuid");
    kmt_fn_t pCloseAd = kmt_proc("D3DKMTCloseAdapter");
    kmt_fn_t pCreateDev = kmt_proc("D3DKMTCreateDevice");
    kmt_fn_t pEscape = kmt_proc("D3DKMTEscape");
    CHECK(pEnum2 && pOpenLuid && pCloseAd && pCreateDev && pEscape, "resolve D3DKMT base procs");
    if (!pEnum2 || !pOpenLuid || !pCloseAd || !pCreateDev || !pEscape) return;

    /* S148-OPEN-20: NULL, zero LUID, and bogus LUID must all return STATUS_INVALID_PARAMETER (0xC000000D) */
    CHECK(pOpenLuid(NULL) == ST_INVALID_PARAMETER, "OpenAdapterFromLuid(NULL)");
    KMT_OPENADAPTERFROMLUID_ ol = { { 0, 0 }, 0 };
    CHECK(pOpenLuid(&ol) == ST_INVALID_PARAMETER, "OpenAdapterFromLuid(0,0) -> INVALID_PARAMETER");
    ol.AdapterLuid.LowPart = 0xDEADBEEFu;
    ol.AdapterLuid.HighPart = 0x1234;
    CHECK(pOpenLuid(&ol) == ST_INVALID_PARAMETER, "OpenAdapterFromLuid(bogus) -> INVALID_PARAMETER");

    /* Valid adapter enumeration + open */
    KMT_ENUMADAPTERS2_ ea = { 0, NULL };
    CHECK(pEnum2(&ea) == ST_SUCCESS && ea.NumAdapters > 0, "EnumAdapters2 count=%lu", (unsigned long)ea.NumAdapters);
    KMT_ADAPTERINFO_ *infos = (KMT_ADAPTERINFO_ *)calloc(ea.NumAdapters, sizeof *infos);
    ea.pAdapters = infos;
    CHECK(pEnum2(&ea) == ST_SUCCESS, "EnumAdapters2 fill");
    ol.AdapterLuid = infos[0].AdapterLuid;
    ol.hAdapter = 0;
    CHECK(pOpenLuid(&ol) == ST_SUCCESS && ol.hAdapter != 0, "OpenAdapterFromLuid(valid)");
    for (ULONG i = 0; i < ea.NumAdapters; i++) {
        KMT_CLOSEADAPTER_ cl = { infos[i].hAdapter };
        pCloseAd(&cl);
    }
    free(infos);

    KMT_CREATEDEVICE_ cd;
    memset(&cd, 0, sizeof cd);
    cd.hAdapter = ol.hAdapter;
    CHECK(pCreateDev(&cd) == ST_SUCCESS && cd.hDevice != 0, "D3DKMTCreateDevice");
    *out_adapter = ol.hAdapter;
    *out_device = cd.hDevice;

    /* H-14: Wine/DXVK D3DKMTEscape(0x80000001, 16B RECT, hContext=HWND) */
    HWND hw = CreateWindowExA(0, "STATIC", "h14_esc", WS_POPUP, 0, 0, 64, 48, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "H-14: CreateWindowExA");
    RECT rc = { 0, 0, 64, 48 };
    KMT_ESCAPE_ esc;
    memset(&esc, 0, sizeof esc);
    esc.Type = 0x80000001u;
    esc.pPrivateDriverData = &rc;
    esc.PrivateDriverDataSize = sizeof(RECT);
    esc.hContext = (UINT)(uintptr_t)hw;
    CHECK(pEscape(&esc) == ST_SUCCESS, "H-14: D3DKMTEscape(0x80000001, hDevice=0, valid HWND)");

    esc.hAdapter = ol.hAdapter;
    esc.hDevice = cd.hDevice;
    CHECK(pEscape(&esc) == ST_SUCCESS, "H-14: D3DKMTEscape(0x80000001, valid hDevice, valid HWND)");

    /* Boundary/error checks */
    esc.PrivateDriverDataSize = 8;
    CHECK(pEscape(&esc) == ST_INVALID_PARAMETER, "H-14: wrong size 8 rejected");
    esc.PrivateDriverDataSize = sizeof(RECT);
    esc.pPrivateDriverData = NULL;
    CHECK(pEscape(&esc) == ST_INVALID_PARAMETER, "H-14: NULL payload rejected");
    esc.pPrivateDriverData = &rc;
    esc.hContext = 0;
    CHECK(pEscape(&esc) == ST_INVALID_PARAMETER, "H-14: zero hContext rejected");
    esc.hContext = 0x12345678u;
    CHECK(pEscape(&esc) == ST_INVALID_PARAMETER, "H-14: bogus HWND rejected");
    esc.hContext = (UINT)(uintptr_t)hw;
    esc.hDevice = 0xDEADBEEFu;
    CHECK(pEscape(&esc) == ST_INVALID_PARAMETER, "H-14: bogus hDevice rejected");
    esc.hDevice = 0;
    DestroyWindow(hw);
    CHECK(pEscape(&esc) == ST_INVALID_PARAMETER, "H-14: destroyed HWND rejected");
}

/* ---- 2. H-8: Native D3DKMT sync <-> Vulkan sync (same-process & cross-process) ---- */
typedef struct {
    kmt_fn_t pSignalCpu;
    UINT hDevice;
    UINT hSync;
    UINT64 value;
} AsyncSigArg;

static DWORD WINAPI async_kmt_signal_thread(LPVOID arg)
{
    AsyncSigArg *a = (AsyncSigArg *)arg;
    Sleep(25);
    KMT_SIGNALCPU_ s = { a->hDevice, 1, &a->hSync, &a->value, 0 };
    a->pSignalCpu(&s);
    return 0;
}

static void test_h8_d3dkmt_vk_sync(UINT hDev)
{
    kmt_fn_t pCreateSync2 = kmt_proc("D3DKMTCreateSynchronizationObject2");
    kmt_fn_t pDestroySync = kmt_proc("D3DKMTDestroySynchronizationObject");
    kmt_fn_t pOpenSync    = kmt_proc("D3DKMTOpenSynchronizationObject");
    kmt_fn_t pSignalCpu   = kmt_proc("D3DKMTSignalSynchronizationObjectFromCpu");
    kmt_fn_t pWaitCpu     = kmt_proc("D3DKMTWaitForSynchronizationObjectFromCpu");
    kmt_share_t pShare    = (kmt_share_t)(void *)kmt_proc("D3DKMTShareObjects");
    CHECK(pCreateSync2 && pDestroySync && pOpenSync && pSignalCpu && pWaitCpu && pShare, "H-8: resolve KMT sync procs");
    if (!pCreateSync2 || !pDestroySync || !pOpenSync || !pSignalCpu || !pWaitCpu || !pShare) return;

    /* Dead/bogus global sync handle must fail cleanly */
    KMT_OPENSYNC_ bad_os;
    memset(&bad_os, 0, sizeof bad_os);
    bad_os.hSharedHandle = 0x40FFFFFFu;
    CHECK(pOpenSync(&bad_os) == ST_INVALID_PARAMETER, "H-8: dead global sync rejected");

    VkCtx v;
    if (!vk_init(&v)) {
        printf("H-8: skipping Vulkan half (no Vulkan ICD)\n");
        return;
    }

    /* 8a. Native D3DKMT MONITORED_FENCE -> D3DKMTShareObjects (NT) -> Vulkan timeline semaphore */
    KMT_CREATESYNC2_ cs;
    memset(&cs, 0, sizeof cs);
    cs.hDevice = hDev;
    cs.Info.Type = 5 /* MONITORED_FENCE */;
    cs.Info.Flags = 0x1 | 0x2 /* SHARED | NT_SECURITY_SHARING */;
    cs.Info.MonitoredFence.InitialFenceValue = 10;
    CHECK(pCreateSync2(&cs) == ST_SUCCESS && cs.hSyncObject != 0 && cs.Info.MonitoredFence.FenceValueCPUVirtualAddress != NULL,
          "H-8a: D3DKMTCreateSynchronizationObject2(MONITORED_FENCE, initial=10)");
    volatile UINT64 *cpu_va = (volatile UINT64 *)cs.Info.MonitoredFence.FenceValueCPUVirtualAddress;
    CHECK(*cpu_va == 10, "H-8a: initial CPU VA=%llu", (unsigned long long)*cpu_va);

    KMT_OBJATTR_ oa;
    memset(&oa, 0, sizeof oa);
    oa.Length = sizeof oa;
    HANDLE hNt = NULL;
    CHECK(pShare(1, &cs.hSyncObject, &oa, 0x10000000u, &hNt) == ST_SUCCESS && hNt != NULL, "H-8a: D3DKMTShareObjects");

    VkSemaphoreTypeCreateInfo_ tci = { VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO, NULL, VK_SEMAPHORE_TYPE_TIMELINE, 0 };
    VkSemaphoreCreateInfo_ sci = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, &tci, 0 };
    VkSemaphore sem = 0;
    CHECK(v.CreateSemaphore(v.dev, &sci, NULL, &sem) == VK_SUCCESS && sem != 0, "H-8a: vkCreateSemaphore(TIMELINE)");

    VkImportSemaphoreWin32HandleInfoKHR_ imp = {
        VK_STRUCTURE_TYPE_IMPORT_SEMAPHORE_WIN32_HANDLE_INFO_KHR, NULL, sem, 0,
        VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_D3D12_FENCE_BIT, hNt, NULL
    };
    CHECK(v.ImportSemaphoreWin32(v.dev, &imp) == VK_SUCCESS, "H-8a: vkImportSemaphoreWin32(D3D12_FENCE_BIT)");

    uint64_t val = 0;
    CHECK(v.GetSemVal(v.dev, sem, &val) == VK_SUCCESS && val == 10, "H-8a: vkGetSemaphoreCounterValue=%llu (expect 10)", (unsigned long long)val);

    /* D3DKMT CPU signal -> Vulkan counter & wait */
    UINT64 v42 = 42;
    KMT_SIGNALCPU_ sig_cpu = { hDev, 1, &cs.hSyncObject, &v42, 0 };
    CHECK(pSignalCpu(&sig_cpu) == ST_SUCCESS, "H-8a: D3DKMTSignalCpu(42)");
    CHECK(v.GetSemVal(v.dev, sem, &val) == VK_SUCCESS && val == 42, "H-8a: vkGetSemaphoreCounterValue after KMT signal=%llu", (unsigned long long)val);
    uint64_t w42 = 42, w99 = 99;
    VkSemaphoreWaitInfo_ wi = { VK_STRUCTURE_TYPE_SEMAPHORE_WAIT_INFO, NULL, 0, 1, &sem, &w42 };
    CHECK(v.WaitSems(v.dev, &wi, 0) == VK_SUCCESS, "H-8a: vkWaitSemaphores(42, 0) -> SUCCESS");
    wi.pValues = &w99;
    CHECK(v.WaitSems(v.dev, &wi, 5000000ull) == VK_TIMEOUT, "H-8a: vkWaitSemaphores(99, 5ms) -> TIMEOUT");

    /* Async thread D3DKMT signal unblocks blocking vkWaitSemaphores (using UINT64_MAX - 1 to also pin
     * R1 #4 i386 32-bit time_t deadline clamping with zero EINVAL/busy-spin!) */
    AsyncSigArg targ = { pSignalCpu, hDev, cs.hSyncObject, 100 };
    HANDLE th = CreateThread(NULL, 0, async_kmt_signal_thread, &targ, 0, NULL);
    CHECK(th != NULL, "H-8a: CreateThread");
    uint64_t w100 = 100;
    wi.pValues = &w100;
    CHECK(v.WaitSems(v.dev, &wi, UINT64_MAX - 1ull) == VK_SUCCESS, "H-8a: async D3DKMT signal unblocked vkWaitSemaphores(100, UINT64_MAX-1)");
    if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }

    /* Vulkan CPU signal -> D3DKMT CPU VA & WaitForSynchronizationObjectFromCpu */
    VkSemaphoreSignalInfo_ vsig = { VK_STRUCTURE_TYPE_SEMAPHORE_SIGNAL_INFO, NULL, sem, 150 };
    CHECK(v.SignalSem(v.dev, &vsig) == VK_SUCCESS, "H-8a: vkSignalSemaphore(150)");
    CHECK(*cpu_va == 150, "H-8a: D3DKMT CPU VA after vkSignalSemaphore=%llu", (unsigned long long)*cpu_va);
    UINT64 w150 = 150;
    KMT_WAITCPU_ wcpu = { hDev, 1, &cs.hSyncObject, &w150, NULL, 0 };
    CHECK(pWaitCpu(&wcpu) == ST_SUCCESS, "H-8a: D3DKMTWaitCpu(150)");

    /* Vulkan GPU vkQueueSubmit waiting on 150 and signaling 200 -> D3DKMT observes 200 */
    if (v.queue) {
        uint64_t wait_v = 150, sig_v = 200;
        uint32_t stage = 0x00010000u /* ALL_COMMANDS */;
        VkTimelineSemaphoreSubmitInfo_ tl = { VK_STRUCTURE_TYPE_TIMELINE_SEMAPHORE_SUBMIT_INFO, NULL, 1, &wait_v, 1, &sig_v };
        VkSubmitInfo_ sub = { VK_STRUCTURE_TYPE_SUBMIT_INFO, &tl, 1, &sem, &stage, 0, NULL, 1, &sem };
        CHECK(v.QueueSubmit(v.queue, 1, &sub, 0) == VK_SUCCESS, "H-8a: vkQueueSubmit(wait=150, sig=200)");
        UINT64 w200 = 200;
        wcpu.FenceValueArray = &w200;
        CHECK(pWaitCpu(&wcpu) == ST_SUCCESS && *cpu_va == 200, "H-8a: D3DKMT saw vkQueueSubmit signal 200 (va=%llu)", (unsigned long long)*cpu_va);

        /* vkQueueSubmit2 waiting on 200 and signaling 250 -> D3DKMT observes 250 */
        if (v.QueueSubmit2) {
            VkSemaphoreSubmitInfo_ wsi = { VK_STRUCTURE_TYPE_SEMAPHORE_SUBMIT_INFO, NULL, sem, 200, 0x00010000ull, 0 };
            VkSemaphoreSubmitInfo_ ssi = { VK_STRUCTURE_TYPE_SEMAPHORE_SUBMIT_INFO, NULL, sem, 250, 0x00010000ull, 0 };
            VkSubmitInfo2_ sub2 = { VK_STRUCTURE_TYPE_SUBMIT_INFO_2, NULL, 0, 1, &wsi, 0, NULL, 1, &ssi };
            CHECK(v.QueueSubmit2(v.queue, 1, &sub2, 0) == VK_SUCCESS, "H-8a: vkQueueSubmit2(wait=200, sig=250)");
            UINT64 w250 = 250;
            wcpu.FenceValueArray = &w250;
            CHECK(pWaitCpu(&wcpu) == ST_SUCCESS && *cpu_va == 250, "H-8a: D3DKMT saw vkQueueSubmit2 signal 250 (va=%llu)", (unsigned long long)*cpu_va);
        }
    }

    v.DestroySemaphore(v.dev, sem, NULL);
    CloseHandle(hNt);
    KMT_DESTROYSYNC_ ds = { cs.hSyncObject };
    pDestroySync(&ds);

    /* R1 #2 regression: binary sw_sem (KMT_SYNC_FENCE, Type=3) must be consumed on wait so a second wait
     * blocks until re-signaled rather than returning immediately on a stale value=1. */
    {
        KMT_CREATESYNC2_ bcs;
        memset(&bcs, 0, sizeof bcs);
        bcs.hDevice = hDev;
        bcs.Info.Type = 3 /* KMT_SYNC_FENCE (non-monitored / binary) */;
        bcs.Info.Flags = 0x1 | 0x2 /* SHARED | NT_SECURITY */;
        bcs.Info.MonitoredFence.InitialFenceValue = 0;
        CHECK(pCreateSync2(&bcs) == ST_SUCCESS && bcs.hSyncObject != 0, "H-8c: create binary KMT_SYNC_FENCE");
        HANDLE hBinNt = NULL;
        CHECK(pShare(1, &bcs.hSyncObject, &oa, 0x10000000u, &hBinNt) == ST_SUCCESS && hBinNt != NULL, "H-8c: share binary fence");
        if (hBinNt && v.queue) {
            VkSemaphoreCreateInfo_ bsci = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, NULL, 0 };
            VkSemaphore bsem = 0;
            CHECK(v.CreateSemaphore(v.dev, &bsci, NULL, &bsem) == VK_SUCCESS && bsem != 0, "H-8c: binary vkCreateSemaphore");
            VkImportSemaphoreWin32HandleInfoKHR_ bimp = {
                VK_STRUCTURE_TYPE_IMPORT_SEMAPHORE_WIN32_HANDLE_INFO_KHR, NULL, bsem, 0,
                0x00000002 /* VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT */, hBinNt, NULL
            };
            CHECK(v.ImportSemaphoreWin32(v.dev, &bimp) == VK_SUCCESS, "H-8c: import binary sw_sem");
            /* Signal binary sem via queue submit -> wait consumes 1 -> 0 -> poll counter is now 0 */
            VkSubmitInfo_ sig_sub = { VK_STRUCTURE_TYPE_SUBMIT_INFO, NULL, 0, NULL, NULL, 0, NULL, 1, &bsem };
            CHECK(v.QueueSubmit(v.queue, 1, &sig_sub, 0) == VK_SUCCESS, "H-8c: signal binary sw_sem");
            uint32_t stg = 0x00010000u;
            VkSubmitInfo_ wait_sub = { VK_STRUCTURE_TYPE_SUBMIT_INFO, NULL, 1, &bsem, &stg, 0, NULL, 0, NULL };
            CHECK(v.QueueSubmit(v.queue, 1, &wait_sub, 0) == VK_SUCCESS, "H-8c: first wait consumes binary sw_sem");
            uint64_t after_consume = 99;
            CHECK(v.GetSemVal(v.dev, bsem, &after_consume) == VK_SUCCESS && after_consume == 0,
                  "H-8c: binary sw_sem reset to 0 after wait (got=%llu)", (unsigned long long)after_consume);
            uint64_t one = 1;
            VkSemaphoreWaitInfo_ bwi = { VK_STRUCTURE_TYPE_SEMAPHORE_WAIT_INFO, NULL, 0, 1, &bsem, &one };
            CHECK(v.WaitSems(v.dev, &bwi, 5000000ull) == VK_TIMEOUT, "H-8c: second wait times out until re-signaled");
            v.DestroySemaphore(v.dev, bsem, NULL);
        }
        if (hBinNt) CloseHandle(hBinNt);
        KMT_DESTROYSYNC_ bds = { bcs.hSyncObject };
        if (bcs.hSyncObject) pDestroySync(&bds);
    }
    vk_fini(&v);

    /* 8b. Cross-process global KMT monitored fence: parent creates -> child opens & signals 77 via Vulkan -> parent wakes */
    KMT_CREATESYNC2_ gcs;
    memset(&gcs, 0, sizeof gcs);
    gcs.hDevice = hDev;
    gcs.Info.Type = 5 /* MONITORED_FENCE */;
    gcs.Info.Flags = 0x1 /* SHARED (global KMT) */;
    gcs.Info.MonitoredFence.InitialFenceValue = 5;
    CHECK(pCreateSync2(&gcs) == ST_SUCCESS && gcs.Info.SharedHandle != 0, "H-8b: global shared MONITORED_FENCE");
    if (gcs.Info.SharedHandle) {
        WCHAR exe[MAX_PATH], cmd[MAX_PATH + 64];
        GetModuleFileNameW(NULL, exe, MAX_PATH);
        swprintf(cmd, MAX_PATH + 64, L"\"%ls\" --child-gsync %u", exe, gcs.Info.SharedHandle);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        memset(&pi, 0, sizeof pi);
        si.cb = sizeof si;
        BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "H-8b: spawn cross-process child");
        if (ok) {
            CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "H-8b: child exited in time");
            DWORD ec = 1;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(ec == 0, "H-8b: child exit code=%lu", (unsigned long)ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            volatile UINT64 *gva = (volatile UINT64 *)gcs.Info.MonitoredFence.FenceValueCPUVirtualAddress;
            CHECK(gva && *gva == 77, "H-8b: parent observed child's cross-process fence value=%llu (expect 77)",
                  gva ? (unsigned long long)*gva : 0ull);
        }
        KMT_DESTROYSYNC_ gds = { gcs.hSyncObject };
        pDestroySync(&gds);
    }
}

/* ---- 3. H-11 (DComp SurfaceHandle + IDXGIFactoryMedia), H-12 (MF StagingSurfaceWrapper), H-13 (DWM SharedSurface) ---- */
static void test_d3d11_handoffs(UINT hDev, int h11_only_compose)
{
    HMODULE hd3d11 = LoadLibraryA("d3d11.dll");
    typedef HRESULT (WINAPI *fn_D3D11CreateDevice)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT, const D3D_FEATURE_LEVEL *, UINT, UINT, ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
    fn_D3D11CreateDevice pCreateD3D = hd3d11 ? (fn_D3D11CreateDevice)(void *)GetProcAddress(hd3d11, "D3D11CreateDevice") : NULL;
    if (!pCreateD3D) {
        printf("Skipping D3D11 handoffs (no d3d11.dll)\n");
        return;
    }
    ID3D11Device *dev = NULL;
    ID3D11DeviceContext *ctx = NULL;
    HRESULT hr = pCreateD3D(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &dev, NULL, &ctx);
    CHECK(hr == S_OK && dev && ctx, "D3D11CreateDevice hr=0x%lx", (unsigned long)hr);
    if (hr != S_OK || !dev || !ctx) return;

    /* ---- H-12: MFCreateStagingSurfaceWrapper backed by real ID3D11Texture2D ---- */
    if (!h11_only_compose) {
        HMODULE hmf = LoadLibraryA("mfplat.dll");
        typedef HRESULT (WINAPI *fn_stg_t)(void *, void *, void **);
        fn_stg_t pStg = hmf ? (fn_stg_t)(void *)GetProcAddress(hmf, "MFCreateStagingSurfaceWrapper") : NULL;
        CHECK(pStg != NULL, "H-12: resolve MFCreateStagingSurfaceWrapper");
        if (pStg) {
            void *null_out = (void *)(uintptr_t)1;
            CHECK(pStg(NULL, NULL, &null_out) == E_POINTER && null_out == NULL, "H-12: NULL tex -> E_POINTER");

            uint32_t init_px[16 * 8];
            for (int i = 0; i < 16 * 8; i++) init_px[i] = 0xFF336699u;
            D3D11_TEXTURE2D_DESC td;
            memset(&td, 0, sizeof td);
            td.Width = 16; td.Height = 8; td.MipLevels = 1; td.ArraySize = 1;
            td.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
            td.SampleDesc.Count = 1;
            td.Usage = D3D11_USAGE_DEFAULT;
            td.BindFlags = D3D11_BIND_SHADER_RESOURCE;
            D3D11_SUBRESOURCE_DATA init_sd = { init_px, 16 * 4, sizeof init_px };
            ID3D11Texture2D *tex = NULL;
            CHECK(ID3D11Device_CreateTexture2D(dev, &td, &init_sd, &tex) == S_OK && tex != NULL, "H-12: CreateTexture2D");
            if (tex) {
                T_MFMediaBuffer *mb = NULL;
                CHECK(pStg(tex, NULL, (void **)&mb) == S_OK && mb != NULL, "H-12: MFCreateStagingSurfaceWrapper(tex)");
                if (mb) {
                    T_MFDXGIBuffer *dxb = NULL;
                    CHECK(mb->lpVtbl->QI(mb, &kIID_IMFDXGIBuffer, (void **)&dxb) == S_OK && dxb != NULL, "H-12: QI IMFDXGIBuffer");
                    if (dxb) {
                        void *got = NULL;
                        CHECK(dxb->lpVtbl->GetResource(dxb, &IID_ID3D11Texture2D, &got) == S_OK && got == tex, "H-12: GetResource == tex");
                        if (got) IUnknown_Release((IUnknown *)got);
                        dxb->lpVtbl->Release(dxb);
                    }
                    T_MF2DBuffer *b2d = NULL;
                    CHECK(mb->lpVtbl->QI(mb, &kIID_IMF2DBuffer, (void **)&b2d) == S_OK && b2d != NULL, "H-12: QI IMF2DBuffer");
                    if (b2d) {
                        BYTE *scan0 = NULL;
                        LONG pitch = 0;
                        CHECK(b2d->lpVtbl->Lock2D(b2d, &scan0, &pitch) == S_OK && scan0 != NULL && pitch >= 64,
                              "H-12: Lock2D pitch=%ld", (long)pitch);
                        if (scan0) {
                            uint32_t px0 = 0, px_last = 0;
                            memcpy(&px0, scan0, 4);
                            memcpy(&px_last, scan0 + 7 * pitch + 15 * 4, 4);
                            CHECK(px0 == 0xFF336699u && px_last == 0xFF336699u,
                                  "H-12: Lock2D read real GPU pixels (0x%08x, 0x%08x)", px0, px_last);
                            /* Write new pattern through Lock2D/Unlock2D and verify GPU texture received it */
                            for (int y = 0; y < 8; y++) {
                                uint32_t *row = (uint32_t *)(scan0 + y * pitch);
                                for (int x = 0; x < 16; x++) row[x] = 0xFFAA5511u;
                            }
                            CHECK(b2d->lpVtbl->Unlock2D(b2d) == S_OK, "H-12: Unlock2D");
                        }
                        b2d->lpVtbl->Release(b2d);
                    }
                    mb->lpVtbl->Release(mb);

                    /* Verify GPU texture now holds 0xFFAA5511 via independent staging readback */
                    td.Usage = D3D11_USAGE_STAGING;
                    td.BindFlags = 0;
                    td.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
                    ID3D11Texture2D *stg = NULL;
                    if (ID3D11Device_CreateTexture2D(dev, &td, NULL, &stg) == S_OK && stg) {
                        ID3D11DeviceContext_CopyResource(ctx, (ID3D11Resource *)stg, (ID3D11Resource *)tex);
                        D3D11_MAPPED_SUBRESOURCE map;
                        memset(&map, 0, sizeof map);
                        if (ID3D11DeviceContext_Map(ctx, (ID3D11Resource *)stg, 0, D3D11_MAP_READ, 0, &map) == S_OK) {
                            uint32_t got_px = *(const uint32_t *)map.pData;
                            CHECK(got_px == 0xFFAA5511u, "H-12: Unlock2D uploaded pixels to GPU (0x%08x)", got_px);
                            ID3D11DeviceContext_Unmap(ctx, (ID3D11Resource *)stg, 0);
                        }
                        ID3D11Texture2D_Release(stg);
                    }
                }
                ID3D11Texture2D_Release(tex);
            }
        }
    }

    /* ---- H-13: DwmpDxGetWindowSharedSurface -> real DXGI/D3DKMT shared resource handle ---- */
    if (!h11_only_compose) {
        HMODULE hdwm = LoadLibraryA("dwmapi.dll");
        typedef LONG (WINAPI *pGetSh_t)(HWND, LUID, HANDLE, DWORD, DWORD *, HANDLE *, ULONGLONG *);
        typedef LONG (WINAPI *pUpdR_t)(HWND, void *, void *, void *, void *, void *, void *, void *, void *);
        pGetSh_t pGetSh = hdwm ? (pGetSh_t)(void *)GetProcAddress(hdwm, "DwmpDxGetWindowSharedSurface") : NULL;
        pUpdR_t pUpdR = hdwm ? (pUpdR_t)(void *)GetProcAddress(hdwm, "DwmpDxUpdateWindowRedirectionBltSurface") : NULL;
        kmt_fn_t pQri = kmt_proc("D3DKMTQueryResourceInfo");
        CHECK(pGetSh && pUpdR && pQri, "H-13: resolve DWM/KMT procs");
        if (pGetSh && pUpdR && pQri) {
            HWND hw = CreateWindowExA(0, "STATIC", "h13_dwm", WS_POPUP, 0, 0, 32, 24, NULL, NULL, NULL, NULL);
            CHECK(hw != NULL, "H-13: CreateWindowExA");
            if (hw) {
                LUID luid = { 0, 0 };
                DWORD fmt = 0;
                HANDLE hSurf = NULL;
                ULONGLONG u1 = 0, u2 = 0;
                CHECK(pGetSh(hw, luid, NULL, 0, &fmt, &hSurf, &u1) == S_OK && fmt == 87 && hSurf != NULL,
                      "H-13: DwmpDxGetWindowSharedSurface fmt=%lu h=%p", (unsigned long)fmt, hSurf);
                CHECK(GetObjectType(hSurf) == 0, "H-13: hSurf is NOT a GDI HBITMAP (type=%lu)", (unsigned long)GetObjectType(hSurf));

                KMT_QUERYRESINFO_ qri;
                memset(&qri, 0, sizeof qri);
                qri.hDevice = hDev;
                qri.hGlobalShare = (UINT)(uintptr_t)hSurf;
                CHECK(pQri(&qri) == ST_SUCCESS && qri.NumAllocations >= 1, "H-13: D3DKMTQueryResourceInfo(hSurf) allocs=%u", qri.NumAllocations);

                ID3D11Texture2D *opened = NULL;
                HRESULT ohr = ID3D11Device_OpenSharedResource(dev, hSurf, &IID_ID3D11Texture2D, (void **)&opened);
                CHECK(ohr == S_OK && opened != NULL, "H-13: ID3D11Device::OpenSharedResource(hSurf) hr=0x%lx", (unsigned long)ohr);
                if (opened) {
                    D3D11_TEXTURE2D_DESC od;
                    ID3D11Texture2D_GetDesc(opened, &od);
                    CHECK(od.Width == 32 && od.Height == 24 && od.Format == DXGI_FORMAT_B8G8R8A8_UNORM,
                          "H-13: opened shared tex %ux%u fmt=%u", od.Width, od.Height, od.Format);
                    ID3D11Texture2D_Release(opened);
                }

                CHECK(pUpdR(hw, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == S_OK, "H-13: UpdateWindowRedirectionBltSurface");
                HANDLE hSurf2 = NULL;
                CHECK(pGetSh(hw, luid, NULL, 0, &fmt, &hSurf2, &u2) == S_OK && hSurf2 == hSurf && u2 > u1,
                      "H-13: updateId bumped (%llu -> %llu)", (unsigned long long)u1, (unsigned long long)u2);
                DestroyWindow(hw);
            }
        }
    }

    /* ---- H-11: DComp CreateSurfaceFromHandle + IDXGIFactoryMedia::CreateSwapChainForCompositionSurfaceHandle ---- */
    {
        HMODULE hdcomp = LoadLibraryA("dcomp.dll");
        typedef HRESULT (WINAPI *fn_DCDev2)(IUnknown *, REFIID, void **);
        typedef HRESULT (WINAPI *fn_DCSurfH)(DWORD, void *, HANDLE *);
        typedef int64_t (WINAPI *fn_DCTest)(int);
        fn_DCDev2 pDCDev2 = hdcomp ? (fn_DCDev2)(void *)GetProcAddress(hdcomp, "DCompositionCreateDevice2") : NULL;
        fn_DCSurfH pDCSurfH = hdcomp ? (fn_DCSurfH)(void *)GetProcAddress(hdcomp, "DCompositionCreateSurfaceHandle") : NULL;
        fn_DCTest pDCTest = hdcomp ? (fn_DCTest)(void *)GetProcAddress(hdcomp, "TitaniaDcompTest") : NULL;
        CHECK(pDCDev2 && pDCSurfH, "H-11: resolve dcomp exports");
        if (pDCDev2 && pDCSurfH) {
            IDXGIDevice *dxdev = NULL;
            IDXGIAdapter *adp = NULL;
            IDXGIFactory2 *fac2 = NULL;
            T_FactoryMedia *fmed = NULL;
            CHECK(ID3D11Device_QueryInterface(dev, &IID_IDXGIDevice, (void **)&dxdev) == S_OK && dxdev, "H-11: QI IDXGIDevice");
            CHECK(dxdev && IDXGIDevice_GetAdapter(dxdev, &adp) == S_OK && adp, "H-11: GetAdapter");
            CHECK(adp && IDXGIAdapter_GetParent(adp, &IID_IDXGIFactory2, (void **)&fac2) == S_OK && fac2, "H-11: GetParent(IDXGIFactory2)");

            T_DCompDev *dc = NULL;
            CHECK(pDCDev2((IUnknown *)dxdev, &kIID_IDCompDesktopDev, (void **)&dc) == S_OK && dc, "H-11: DCompositionCreateDevice2");
            CHECK(fac2 && IDXGIFactory2_QueryInterface(fac2, &kIID_IDXGIFactoryMedia, (void **)&fmed) == S_OK && fmed,
                  "H-11: QI IDXGIFactoryMedia on DXGI factory");
            if (dc && fmed) {
                /* QI round-trip back to IDXGIFactory2, COM identity on IID_IUnknown (R1 #6), and decode E_NOTIMPL */
                IDXGIFactory2 *fac_back = NULL;
                CHECK(fmed->lpVtbl->QI(fmed, &IID_IDXGIFactory2, (void **)&fac_back) == S_OK && fac_back != NULL,
                      "H-11: FactoryMedia QI back to IDXGIFactory2");
                if (fac_back) IDXGIFactory2_Release(fac_back);
                IUnknown *unk1 = NULL, *unk2 = NULL;
                CHECK(IDXGIFactory2_QueryInterface(fac2, &IID_IUnknown, (void **)&unk1) == S_OK &&
                      fmed->lpVtbl->QI(fmed, &IID_IUnknown, (void **)&unk2) == S_OK &&
                      unk1 != NULL && unk1 == unk2,
                      "H-11: FactoryMedia COM identity (unk1=%p unk2=%p)", (void *)unk1, (void *)unk2);
                if (unk1) IUnknown_Release(unk1);
                if (unk2) IUnknown_Release(unk2);
                void *dec_out = (void *)(uintptr_t)1;
                CHECK(fmed->lpVtbl->CreateDecodeSwapChainForCompositionSurfaceHandle(fmed, (IUnknown *)dev, NULL, NULL, NULL, NULL, &dec_out) == E_NOTIMPL && dec_out == NULL,
                      "H-11: CreateDecodeSwapChain -> E_NOTIMPL");

                DXGI_SWAP_CHAIN_DESC1 sd;
                memset(&sd, 0, sizeof sd);
                sd.Width = 64; sd.Height = 64;
                sd.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
                sd.SampleDesc.Count = 1;
                sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
                sd.BufferCount = 2;
                sd.Scaling = DXGI_SCALING_STRETCH;
                sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL;
                sd.AlphaMode = DXGI_ALPHA_MODE_IGNORE;

                /* Bad handle & read-only handle rejected cleanly */
                IDXGISwapChain1 *bad_sc = NULL;
                CHECK(fmed->lpVtbl->CreateSwapChainForCompositionSurfaceHandle(fmed, (IUnknown *)dev, (HANDLE)(uintptr_t)0xDEADu, &sd, NULL, &bad_sc) == (HRESULT)0x80070006,
                      "H-11: invalid surface handle -> E_HANDLE");
                HANDLE hRO = NULL;
                CHECK(pDCSurfH(0x1 /* READ only */, NULL, &hRO) == S_OK && hRO, "H-11: create READ-only handle");
                if (hRO) {
                    CHECK(fmed->lpVtbl->CreateSwapChainForCompositionSurfaceHandle(fmed, (IUnknown *)dev, hRO, &sd, NULL, &bad_sc) == E_ACCESSDENIED,
                          "H-11: READ-only handle -> E_ACCESSDENIED");
                    CloseHandle(hRO);
                }

                /* Full composition workflow: SurfaceHandle -> CreateSwapChainForCompositionSurfaceHandle -> CreateSurfaceFromHandle -> SetContent -> Present -> Commit */
                HANDLE hSurf = NULL;
                CHECK(pDCSurfH(0x3 /* ALL_ACCESS */, NULL, &hSurf) == S_OK && hSurf, "H-11: DCompositionCreateSurfaceHandle");
                IDXGISwapChain1 *sc = NULL;
                CHECK(hSurf && fmed->lpVtbl->CreateSwapChainForCompositionSurfaceHandle(fmed, (IUnknown *)dev, hSurf, &sd, NULL, &sc) == S_OK && sc,
                      "H-11: CreateSwapChainForCompositionSurfaceHandle");

                HWND hw = CreateWindowExA(0, "STATIC", "h11_dcomp", WS_POPUP | WS_VISIBLE, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
                T_DCompTarget *tgt = NULL;
                T_DCompVisual *vis = NULL;
                IUnknown *content = NULL;
                CHECK(hw && dc->lpVtbl->CreateTargetForHwnd(dc, hw, TRUE, &tgt) == S_OK && tgt, "H-11: CreateTargetForHwnd");
                CHECK(dc->lpVtbl->CreateVisual(dc, &vis) == S_OK && vis, "H-11: CreateVisual");
                CHECK(hSurf && dc->lpVtbl->CreateSurfaceFromHandle(dc, hSurf, &content) == S_OK && content, "H-11: CreateSurfaceFromHandle");
                if (tgt && vis && content && sc) {
                    if (pDCTest) pDCTest(3); /* enable composed frame capture */
                    CHECK(vis->lpVtbl->SetContent(vis, content) == S_OK, "H-11: SetContent(SurfaceHandleContent)");
                    CHECK(tgt->lpVtbl->SetRoot(tgt, vis) == S_OK, "H-11: SetRoot");

                    /* Fill backbuffer with distinct solid color (BGRA: B=0x20, G=0x80, R=0xE0, A=0xFF) */
                    ID3D11Texture2D *bb = NULL;
                    CHECK(IDXGISwapChain1_GetBuffer(sc, 0, &IID_ID3D11Texture2D, (void **)&bb) == S_OK && bb, "H-11: GetBuffer(0)");
                    if (bb) {
                        ID3D11RenderTargetView *rtv = NULL;
                        CHECK(ID3D11Device_CreateRenderTargetView(dev, (ID3D11Resource *)bb, NULL, &rtv) == S_OK && rtv, "H-11: CreateRTV");
                        if (rtv) {
                            float col[4] = { 0xE0 / 255.0f, 0x80 / 255.0f, 0x20 / 255.0f, 1.0f };
                            ID3D11DeviceContext_ClearRenderTargetView(ctx, rtv, col);
                            ID3D11DeviceContext_Flush(ctx);
                            ID3D11RenderTargetView_Release(rtv);
                        }
                        ID3D11Texture2D_Release(bb);
                    }
                    CHECK(dc->lpVtbl->Commit(dc) == S_OK, "H-11: Commit");
                    CHECK(IDXGISwapChain1_Present(sc, 0, 0) == S_OK, "H-11: Present");

                    if (pDCTest && h11_only_compose) {
                        int64_t stats = pDCTest(0);
                        int64_t composed = stats & 0xFFFFFFFFll;
                        int64_t px = pDCTest(0x40000000 | (16 << 14) | 16);
                        uint32_t b = (uint32_t)(px & 0xFF), g = (uint32_t)((px >> 8) & 0xFF), r = (uint32_t)((px >> 16) & 0xFF);
                        CHECK(composed >= 1, "H-11: SurfaceHandleContent actually composed (composed=%lld)", (long long)composed);
                        CHECK(px >= 0 && r >= 0xD0 && g >= 0x70 && g <= 0x90 && b >= 0x10 && b <= 0x30,
                              "H-11: composed pixel matched swapchain color (px=0x%llx R=%u G=%u B=%u)",
                              (unsigned long long)px, r, g, b);
                        pDCTest(4); /* release shot */
                    } else if (pDCTest) {
                        pDCTest(4);
                    }

                    /* Cleanup order test: destroy handle & content before swapchain, then swapchain */
                    vis->lpVtbl->SetContent(vis, NULL);
                    dc->lpVtbl->Commit(dc);
                    IUnknown_Release(content);
                    CloseHandle(hSurf);
                    hSurf = NULL;
                    IDXGISwapChain1_Release(sc);
                    sc = NULL;
                }
                if (vis) vis->lpVtbl->Release(vis);
                if (tgt) tgt->lpVtbl->Release(tgt);
                if (hw) DestroyWindow(hw);
                if (sc) IDXGISwapChain1_Release(sc);
                if (hSurf) CloseHandle(hSurf);

                /* Reverse cleanup order: release swapchain while handle is still live */
                HANDLE hSurf2 = NULL;
                IDXGISwapChain1 *sc2 = NULL;
                if (pDCSurfH(0x3, NULL, &hSurf2) == S_OK && hSurf2) {
                    CHECK(fmed->lpVtbl->CreateSwapChainForCompositionSurfaceHandle(fmed, (IUnknown *)dev, hSurf2, &sd, NULL, &sc2) == S_OK && sc2,
                          "H-11: second CreateSwapChainForCompositionSurfaceHandle");
                    if (sc2) IDXGISwapChain1_Release(sc2);
                    CloseHandle(hSurf2);
                }
            }
            if (fmed) fmed->lpVtbl->Release(fmed);
            if (dc) dc->lpVtbl->Release(dc);
            if (fac2) IDXGIFactory2_Release(fac2);
            if (adp) IDXGIAdapter_Release(adp);
            if (dxdev) IDXGIDevice_Release(dxdev);
        }
    }

    ID3D11DeviceContext_Release(ctx);
    ID3D11Device_Release(dev);
}

static void test_h8_gl_sync(UINT hDev)
{
    HMODULE hgl = LoadLibraryA("opengl32.dll");
    if (!hgl) return;
    typedef HGLRC (WINAPI *fn_cc)(HDC);
    typedef BOOL  (WINAPI *fn_mc)(HDC, HGLRC);
    typedef BOOL  (WINAPI *fn_dc)(HGLRC);
    typedef void *(WINAPI *fn_gpa)(const char *);
    typedef const char *(WINAPI *fn_gs)(unsigned int);
    fn_cc pCC = (fn_cc)(void *)GetProcAddress(hgl, "wglCreateContext");
    fn_mc pMC = (fn_mc)(void *)GetProcAddress(hgl, "wglMakeCurrent");
    fn_dc pDC = (fn_dc)(void *)GetProcAddress(hgl, "wglDeleteContext");
    fn_gpa pGPA = (fn_gpa)(void *)GetProcAddress(hgl, "wglGetProcAddress");
    fn_gs pGS = (fn_gs)(void *)GetProcAddress(hgl, "glGetString");
    if (!pCC || !pMC || !pDC || !pGPA || !pGS) return;

    HWND hw = CreateWindowExA(0, "STATIC", "h8_gl", WS_POPUP, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
    HDC dc = hw ? GetDC(hw) : NULL;
    if (!dc) { if (hw) DestroyWindow(hw); return; }
    PIXELFORMATDESCRIPTOR pfd;
    memset(&pfd, 0, sizeof pfd);
    pfd.nSize = sizeof pfd; pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
    pfd.iPixelType = PFD_TYPE_RGBA; pfd.cColorBits = 32;
    int pf = ChoosePixelFormat(dc, &pfd);
    HGLRC rc = (pf && SetPixelFormat(dc, pf, &pfd)) ? pCC(dc) : NULL;
    if (rc && pMC(dc, rc)) {
        const char *exts = pGS(0x1F03 /* GL_EXTENSIONS */);
        if (exts && strstr(exts, "GL_EXT_semaphore_win32")) {
            typedef void (WINAPI *fn_gen)(int, unsigned int *);
            typedef void (WINAPI *fn_del)(int, const unsigned int *);
            typedef void (WINAPI *fn_imp)(unsigned int, unsigned int, void *);
            typedef void (WINAPI *fn_sig)(unsigned int, unsigned int, const unsigned int *, unsigned int, const unsigned int *, const unsigned int *);
            fn_gen pGen = (fn_gen)pGPA("glGenSemaphoresEXT");
            fn_del pDel = (fn_del)pGPA("glDeleteSemaphoresEXT");
            fn_imp pImp = (fn_imp)pGPA("glImportSemaphoreWin32HandleEXT");
            fn_sig pSig = (fn_sig)pGPA("glSignalSemaphoreEXT");
            kmt_fn_t pCreateSync2 = kmt_proc("D3DKMTCreateSynchronizationObject2");
            kmt_fn_t pDestroySync = kmt_proc("D3DKMTDestroySynchronizationObject");
            kmt_share_t pShare = (kmt_share_t)(void *)kmt_proc("D3DKMTShareObjects");
            if (pGen && pDel && pImp && pSig && pCreateSync2 && pDestroySync && pShare) {
                KMT_CREATESYNC2_ cs;
                memset(&cs, 0, sizeof cs);
                cs.hDevice = hDev;
                cs.Info.Type = 5 /* MONITORED_FENCE */;
                cs.Info.Flags = 0x1 | 0x2 /* SHARED | NT_SECURITY */;
                cs.Info.MonitoredFence.InitialFenceValue = 0;
                if (pCreateSync2(&cs) == ST_SUCCESS) {
                    KMT_OBJATTR_ oa;
                    memset(&oa, 0, sizeof oa);
                    oa.Length = sizeof oa;
                    HANDLE hNt = NULL;
                    if (pShare(1, &cs.hSyncObject, &oa, 0x10000000u, &hNt) == ST_SUCCESS && hNt) {
                        unsigned int gl_sem = 0;
                        pGen(1, &gl_sem);
                        CHECK(gl_sem != 0, "H-8 GL: glGenSemaphoresEXT");
                        pImp(gl_sem, 0x9587 /* GL_HANDLE_TYPE_OPAQUE_WIN32_EXT */, hNt);
                        pSig(gl_sem, 0, NULL, 0, NULL, NULL);
                        volatile UINT64 *va = (volatile UINT64 *)cs.Info.MonitoredFence.FenceValueCPUVirtualAddress;
                        CHECK(va && *va >= 1, "H-8 GL: glSignalSemaphoreEXT signaled native D3DKMT fence (va=%llu)",
                              va ? (unsigned long long)*va : 0ull);
                        pDel(1, &gl_sem);
                        CloseHandle(hNt);
                    }
                    KMT_DESTROYSYNC_ ds = { cs.hSyncObject };
                    pDestroySync(&ds);
                }
            }
        }
        pMC(NULL, NULL);
    }
    if (rc) pDC(rc);
    ReleaseDC(hw, dc);
    DestroyWindow(hw);
}

int main(int argc, char **argv)
{
    if (argc == 3 && strcmp(argv[1], "--child-gsync") == 0) {
        return run_child_gsync((UINT)strtoul(argv[2], NULL, 10));
    }
    if (argc == 2 && strcmp(argv[1], "--h11-compose") == 0) {
        test_d3d11_handoffs(0, 1);
        if (g_fail) { printf("TEST_GFX_HANDOFFS_REM_1440 FAIL (%d)\n", g_fail); return 1; }
        printf("TEST_GFX_HANDOFFS_REM_1440 OK\n");
        return 0;
    }

    UINT hAd = 0, hDev = 0;
    test_d3dkmt_luid_and_escape(&hAd, &hDev);
    if (hDev) {
        test_h8_d3dkmt_vk_sync(hDev);
        test_h8_gl_sync(hDev);
        test_d3d11_handoffs(hDev, 0);
        kmt_fn_t pDestroyDev = kmt_proc("D3DKMTDestroyDevice");
        kmt_fn_t pCloseAd = kmt_proc("D3DKMTCloseAdapter");
        KMT_DESTROYDEVICE_ dd = { hDev };
        if (pDestroyDev) pDestroyDev(&dd);
        KMT_CLOSEADAPTER_ cl = { hAd };
        if (pCloseAd && hAd) pCloseAd(&cl);
    }

    if (g_fail) {
        printf("TEST_GFX_HANDOFFS_REM_1440 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_GFX_HANDOFFS_REM_1440 OK\n");
    return 0;
}

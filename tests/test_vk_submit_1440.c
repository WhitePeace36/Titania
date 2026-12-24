/* GFX-9: vkQueueSubmit with the release of a keyed mutex returns at once; the release comes when the card has finished.
 * GFX-15: the device groups come in the order of the GPU preference, as the devices do.
 * The driver is tests/env_gpu_icd.c: a submission ends when the timeline has reached the value it waits for. */
#define VK_NO_PROTOTYPES
#define VK_USE_PLATFORM_WIN32_KHR
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <vulkan/vulkan.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)
#define FUNCS(X) X(vkDestroyInstance) X(vkEnumeratePhysicalDevices) X(vkEnumeratePhysicalDeviceGroups) X(vkGetPhysicalDeviceProperties) X(vkCreateDevice) \
    X(vkDestroyDevice) X(vkGetDeviceQueue) X(vkCreateSemaphore) X(vkAllocateMemory) X(vkFreeMemory) X(vkSignalSemaphore) X(vkQueueSubmit) X(vkQueueSubmit2) \
    X(vkCreateFence) X(vkDestroyFence) X(vkWaitForFences) X(vkQueueWaitIdle) X(vkGetMemoryWin32HandleKHR)
#define X(f) static PFN_##f f;
FUNCS(X)
#undef X
static VkInstance inst;

/* D3DKMT: the other side of the mutex, as Direct3D 11 uses it */
typedef struct { ULONG n; struct { UINT hAdapter; LUID luid; ULONG sources; BOOL precise; } a[16]; } ENUMADAPTERS;
typedef struct { union { UINT hAdapter; void *p; }; UINT Flags, hDevice; void *b; UINT bs; void *al; UINT als; void *pl; UINT pls; } CREATEDEVICE;
typedef struct { UINT hAllocation; const void *priv; UINT size; UINT64 va; ULONG_PTR res[6]; } OPENALLOC;
typedef struct { UINT hDevice; HANDLE h; UINT n; OPENALLOC *info; UINT rs; void *r; UINT ds; void *d; UINT ts; void *t; UINT hResource, hKeyedMutex; void *kr; UINT krs; UINT hSync; } OPENRES;
typedef struct { UINT hKeyedMutex; UINT64 Key; const LARGE_INTEGER *pTimeout; UINT64 FenceValue; void *priv; UINT size; } ACQUIRE;
typedef struct { UINT hKeyedMutex; UINT64 Key; UINT64 FenceValue; void *priv; UINT size; } RELEASE;
typedef LONG (WINAPI *kmt_fn)(void *);
static kmt_fn kmt(const char *n) { return (kmt_fn)(void *)GetProcAddress(LoadLibraryA("gdi32.dll"), n); }

static const char *volatile step = "start";
static DWORD WINAPI watch(void *done)
{
    if (WaitForSingleObject(done, 4000) == WAIT_OBJECT_0) return 0;
    printf("FAIL: hangs in \"%s\"\n", step);
    ExitProcess(3);
}

static void groups(int high)   /* TITANIA_GPU_PREFERENCE is high-performance, else minimum-power */
{
    static const VkPhysicalDeviceType want[2] = { VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU, VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU };
    VkPhysicalDevice pd[2] = { 0 };
    VkPhysicalDeviceGroupProperties g[3];
    memset(g, 0, sizeof g);
    for (int i = 0; i < 3; i++) g[i].sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_GROUP_PROPERTIES;
    uint32_t n = 2, k = 0;
    CHECK(vkEnumeratePhysicalDevices(inst, &n, pd) == VK_SUCCESS && n == 2);
    CHECK(vkEnumeratePhysicalDeviceGroups(inst, &k, NULL) == VK_SUCCESS && k == 2);
    k = 3;
    CHECK(vkEnumeratePhysicalDeviceGroups(inst, &k, g) == VK_SUCCESS && k == 2);
    for (int i = 0; i < 2; i++) {
        VkPhysicalDeviceProperties p, q;
        vkGetPhysicalDeviceProperties(pd[i], &p);
        CHECK(g[i].physicalDeviceCount == 1 && g[i].sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_GROUP_PROPERTIES && !g[i].pNext);
        vkGetPhysicalDeviceProperties(g[i].physicalDevices[0], &q);
        printf("%s: device %d is \"%s\", group %d \"%s\"\n", high ? "high" : "low", i, p.deviceName, i, q.deviceName);
        CHECK(p.deviceType == want[i ^ high]);
        CHECK(g[i].physicalDevices[0] == pd[i]);
        CHECK(g[i].subsetAllocation == (q.deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU));   /* (the driver's mark: the whole entry moved) */
    }
    VkPhysicalDevice first = g[0].physicalDevices[0];
    memset(g[0].physicalDevices, 0, sizeof g[0].physicalDevices);
    k = 1;
    CHECK(vkEnumeratePhysicalDeviceGroups(inst, &k, g) == VK_INCOMPLETE && k == 1 && g[0].physicalDevices[0] == first);
}

static VkDevice dev;
static VkQueue q;
static VkSemaphore sem;
static VkDeviceMemory mem;

static void device(void)
{
    const char *ext[] = { "VK_KHR_external_memory_win32", "VK_KHR_win32_keyed_mutex" };
    float prio = 1;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 2, ext, NULL };
    VkPhysicalDevice pd = VK_NULL_HANDLE;
    uint32_t n = 1;
    vkEnumeratePhysicalDevices(inst, &n, &pd);
    CHECK(vkCreateDevice(pd, &dci, NULL, &dev) == VK_SUCCESS);
    vkGetDeviceQueue(dev, 0, 0, &q);
    VkSemaphoreTypeCreateInfo ti = { VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO, NULL, VK_SEMAPHORE_TYPE_TIMELINE, 0 };
    VkSemaphoreCreateInfo si = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, &ti, 0 };
    CHECK(vkCreateSemaphore(dev, &si, NULL, &sem) == VK_SUCCESS);
    VkExportMemoryAllocateInfo ex = { VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, NULL, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
    VkMemoryAllocateInfo ai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &ex, 4096, 0 };
    CHECK(vkAllocateMemory(dev, &ai, NULL, &mem) == VK_SUCCESS);
}
static void reach(uint64_t v)
{
    VkSemaphoreSignalInfo i = { VK_STRUCTURE_TYPE_SEMAPHORE_SIGNAL_INFO, NULL, sem, v };
    CHECK(vkSignalSemaphore(dev, &i) == VK_SUCCESS);
}
/* a submission that waits for the value need, acquires the key acq (-1: does not) at once and releases the key rel (-1: does not) */
static VkResult submit(int two, uint64_t need, int acq, int rel, VkFence fence)
{
    uint64_t a = (uint64_t)acq, r = (uint64_t)rel;
    uint32_t none = 0;
    VkWin32KeyedMutexAcquireReleaseInfoKHR km = { VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR, NULL, acq >= 0, &mem, &a, &none, rel >= 0, &mem, &r };
    if (two) {
        VkSemaphoreSubmitInfo w = { VK_STRUCTURE_TYPE_SEMAPHORE_SUBMIT_INFO, NULL, sem, need, VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT, 0 };
        VkSubmitInfo2 s = { VK_STRUCTURE_TYPE_SUBMIT_INFO_2, &km, 0, 1, &w, 0, NULL, 0, NULL };
        return vkQueueSubmit2(q, 1, &s, fence);
    }
    VkTimelineSemaphoreSubmitInfo t = { VK_STRUCTURE_TYPE_TIMELINE_SEMAPHORE_SUBMIT_INFO, &km, 1, &need, 0, NULL };
    VkPipelineStageFlags stage = VK_PIPELINE_STAGE_ALL_COMMANDS_BIT;
    VkSubmitInfo s = { VK_STRUCTURE_TYPE_SUBMIT_INFO, &t, 1, &sem, &stage, 0, NULL, 0, NULL };
    return vkQueueSubmit(q, 1, &s, fence);
}

static void keyed(void)
{
    VkFenceCreateInfo fi = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
    VkFence f = VK_NULL_HANDLE;
    device();
    CHECK(vkCreateFence(dev, &fi, NULL, &f) == VK_SUCCESS);

    /* the same mutex as Direct3D sees it */
    ENUMADAPTERS ea = { 0 }; CREATEDEVICE cd = { 0 }; OPENALLOC oa = { 0 }; OPENRES o = { 0 };
    VkMemoryGetWin32HandleInfoKHR gh = { VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL, mem, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
    HANDLE nt = NULL;
    CHECK(vkGetMemoryWin32HandleKHR(dev, &gh, &nt) == VK_SUCCESS && nt);
    CHECK(kmt("D3DKMTEnumAdapters")(&ea) == 0 && ea.n);
    cd.hAdapter = ea.a[0].hAdapter;
    CHECK(kmt("D3DKMTCreateDevice")(&cd) == 0);
    o.hDevice = cd.hDevice; o.h = nt; o.n = 1; o.info = &oa;
    CHECK(kmt("D3DKMTOpenResourceFromNtHandle")(&o) == 0 && o.hKeyedMutex);
    LARGE_INTEGER now = { .QuadPart = 0 };
    kmt_fn acquire = kmt("D3DKMTAcquireKeyedMutex2"), release = kmt("D3DKMTReleaseKeyedMutex2");

    /* what the submission waits for comes from the same thread, after the submit; the next acquire waits for the release */
    uint64_t v = 0;
    for (int two = 0; two < 2; two++)
        for (int own = 0; own < 2; own++) {
            step = two ? "vkQueueSubmit2 before vkSignalSemaphore" : "vkQueueSubmit before vkSignalSemaphore";
            CHECK(submit(two, ++v, 0, 1, own ? f : VK_NULL_HANDLE) == VK_SUCCESS);
            ACQUIRE a = { o.hKeyedMutex, 1, &now, 0, NULL, 0 };
            CHECK(acquire(&a) == 0x102);   /* the card has not finished: still taken */
            step = "vkSignalSemaphore";
            reach(v);
            step = "the acquire after the release";
            CHECK(submit(two, 0, 1, 2, VK_NULL_HANDLE) == VK_SUCCESS);
            if (own) CHECK(vkWaitForFences(dev, 1, &f, VK_TRUE, 1000000000) == VK_SUCCESS);
            CHECK(vkQueueWaitIdle(q) == VK_SUCCESS);
            a.Key = 2;   /* the queue is idle: Direct3D gets it at once */
            CHECK(acquire(&a) == 0);
            RELEASE r = { o.hKeyedMutex, 0, a.FenceValue + 1, NULL, 0 };
            CHECK(release(&r) == 0);
        }

    /* taken and not released: a second acquire of this process fails as before */
    step = "a second acquire";
    CHECK(submit(0, 0, 0, -1, VK_NULL_HANDLE) == VK_SUCCESS);
    CHECK(submit(0, 0, 0, -1, VK_NULL_HANDLE) == VK_ERROR_UNKNOWN);

    /* the memory goes and the device goes while the release is on its way, and what the submission waits for never comes */
    step = "vkDestroyDevice with an unfinished submission";
    CHECK(submit(0, v + 100, -1, 1, VK_NULL_HANDLE) == VK_SUCCESS);
    vkFreeMemory(dev, mem, NULL);
    vkDestroyFence(dev, f, NULL);
    vkDestroyDevice(dev, NULL);
    ACQUIRE a = { o.hKeyedMutex, 1, &now, 0, NULL, 0 };
    CHECK(acquire(&a) == 0);

    /* the device is lost while the release waits: the next submit says so */
    step = "a lost device";
    device();
    CHECK(submit(0, 1, 0, 1, VK_NULL_HANDLE) == VK_SUCCESS);
    reach(666);
    VkResult r = VK_SUCCESS;
    for (int i = 0; i < 1000 && r == VK_SUCCESS; i++) { r = submit(0, 1, -1, 1, VK_NULL_HANDLE); if (!r) Sleep(1); }
    CHECK(r == VK_ERROR_DEVICE_LOST);
    vkFreeMemory(dev, mem, NULL);
    vkDestroyDevice(dev, NULL);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    HANDLE done = CreateEventA(NULL, TRUE, FALSE, NULL);
    CloseHandle(CreateThread(NULL, 0, watch, done, 0, NULL));
    PFN_vkGetInstanceProcAddr gipa = (PFN_vkGetInstanceProcAddr)(void *)GetProcAddress(LoadLibraryA("vulkan-1.dll"), "vkGetInstanceProcAddr");
    PFN_vkCreateInstance create = gipa ? (PFN_vkCreateInstance)gipa(NULL, "vkCreateInstance") : NULL;
    VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "vk_submit", 1, NULL, 0, VK_API_VERSION_1_3 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &app, 0, NULL, 0, NULL };
    if (!create || create(&ici, NULL, &inst)) { printf("VK_SUBMIT SKIP: no Vulkan loader\n"); return 0; }
#define X(f) if (!(f = (PFN_##f)(void *)gipa(inst, #f))) { printf("FAIL: no %s\n", #f); return 1; }
    FUNCS(X)
    if (argc > 1 && !strcmp(argv[1], "groups")) groups(argc > 2 && !strcmp(argv[2], "high")); else keyed();
    vkDestroyInstance(inst, NULL);
    SetEvent(done);
    printf(fails ? "VK_SUBMIT FAILED: %d\n" : "VK_SUBMIT OK\n", fails);
    return fails != 0;
}

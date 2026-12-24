/* A Vulkan driver for tests/test_no_gpu_1440.c and tests/test_vk_submit_1440.c, loaded by the host's Vulkan loader through VK_DRIVER_FILES.
 * EGP_ICD=nodevice, noenum: the installed lavapipe, whose vkCreateDevice or vkEnumeratePhysicalDevices fails.
 * EGP_PASSING=<a function>: it is out of memory in `titania --vk-devices` only (an error that passes). EGP_ASKED=<a file>: gets a byte for each
 * such process.
 * else: two cards (an integrated one first) and a queue whose submissions wait for the values of one timeline semaphore; the
 * value 666 is a lost device: from then on the waits fail, while submissions still "work". */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#include <vulkan/vulkan_core.h>

#define EXPORT __attribute__((visibility("default")))
#define API VKAPI_ATTR
typedef struct { uintptr_t loader; } handle;   /* a dispatchable handle: the loader writes its table here */
static handle the_pd[2] = { { 0x01CDC0DE }, { 0x01CDC0DE } }, the_queue = { 0x01CDC0DE };
struct fence { int submitted; uint64_t need; };

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static uint64_t timeline, queue_need;   /* a submission has ended when the timeline has reached what it and all before it wait for */

static API VkResult VKAPI_CALL Fail(void) { return VK_ERROR_INITIALIZATION_FAILED; }
static API VkResult VKAPI_CALL Nothing(void) { return VK_SUCCESS; }   /* everything else the loader or Titania asks for */

static API VkResult VKAPI_CALL CreateInstance(const VkInstanceCreateInfo *c, const VkAllocationCallbacks *a, VkInstance *out)
{
    (void)c; (void)a;
    handle *h = calloc(1, sizeof *h);
    h->loader = 0x01CDC0DE;
    *out = (VkInstance)h;
    return VK_SUCCESS;
}
static API void VKAPI_CALL DestroyInstance(VkInstance i, const VkAllocationCallbacks *a) { (void)a; free(i); }
static VkResult exts(const char *const *names, uint32_t have, uint32_t *n, VkExtensionProperties *p)
{
    if (!p) { *n = have; return VK_SUCCESS; }
    uint32_t k = *n < have ? *n : have;
    for (uint32_t i = 0; i < k; i++) { memset(&p[i], 0, sizeof p[i]); strcpy(p[i].extensionName, names[i]); p[i].specVersion = 1; }
    *n = k;
    return k < have ? VK_INCOMPLETE : VK_SUCCESS;
}
static API VkResult VKAPI_CALL EnumerateInstanceExtensionProperties(const char *l, uint32_t *n, VkExtensionProperties *p)
{
    static const char *const names[] = { "VK_KHR_external_memory_capabilities", "VK_KHR_get_physical_device_properties2", "VK_KHR_device_group_creation" };
    (void)l;
    return exts(names, 3, n, p);
}
static API VkResult VKAPI_CALL EnumerateDeviceExtensionProperties(VkPhysicalDevice pd, const char *l, uint32_t *n, VkExtensionProperties *p)
{
    static const char *const names[] = { "VK_KHR_external_memory", "VK_KHR_external_memory_fd", "VK_KHR_synchronization2", "VK_KHR_timeline_semaphore" };
    (void)pd; (void)l;
    return exts(names, 4, n, p);
}
static API VkResult VKAPI_CALL EnumerateInstanceVersion(uint32_t *v) { *v = VK_API_VERSION_1_3; return VK_SUCCESS; }
static API VkResult VKAPI_CALL EnumeratePhysicalDevices(VkInstance i, uint32_t *n, VkPhysicalDevice *p)
{
    (void)i;
    if (!p) { *n = 2; return VK_SUCCESS; }
    uint32_t k = *n < 2 ? *n : 2;
    for (uint32_t d = 0; d < k; d++) p[d] = (VkPhysicalDevice)&the_pd[d];
    *n = k;
    return k < 2 ? VK_INCOMPLETE : VK_SUCCESS;
}
static API VkResult VKAPI_CALL EnumeratePhysicalDeviceGroups(VkInstance i, uint32_t *n, VkPhysicalDeviceGroupProperties *g)
{
    (void)i;
    if (!g) { *n = 2; return VK_SUCCESS; }
    uint32_t k = *n < 2 ? *n : 2;
    for (uint32_t d = 0; d < k; d++) { g[d].physicalDeviceCount = 1; g[d].physicalDevices[0] = (VkPhysicalDevice)&the_pd[d]; g[d].subsetAllocation = d; }
    *n = k;
    return k < 2 ? VK_INCOMPLETE : VK_SUCCESS;
}
static API void VKAPI_CALL GetPhysicalDeviceProperties(VkPhysicalDevice pd, VkPhysicalDeviceProperties *p)
{
    int second = pd == (VkPhysicalDevice)&the_pd[1];
    memset(p, 0, sizeof *p);
    p->apiVersion = VK_API_VERSION_1_3;
    p->vendorID = 0x10005;
    p->deviceID = 1 + second;
    p->deviceType = second ? VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU : VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU;
    strcpy(p->deviceName, second ? "env_gpu discrete" : "env_gpu integrated");
}
static API void VKAPI_CALL GetPhysicalDeviceProperties2(VkPhysicalDevice pd, VkPhysicalDeviceProperties2 *p) { GetPhysicalDeviceProperties(pd, &p->properties); }
static API void VKAPI_CALL GetPhysicalDeviceQueueFamilyProperties(VkPhysicalDevice pd, uint32_t *n, VkQueueFamilyProperties *q)
{
    (void)pd;
    if (q && *n) q[0] = (VkQueueFamilyProperties){ VK_QUEUE_GRAPHICS_BIT | VK_QUEUE_COMPUTE_BIT | VK_QUEUE_TRANSFER_BIT, 1, 64, { 1, 1, 1 } };
    *n = 1;
}
static API void VKAPI_CALL GetPhysicalDeviceMemoryProperties(VkPhysicalDevice pd, VkPhysicalDeviceMemoryProperties *p)
{
    (void)pd;
    memset(p, 0, sizeof *p);
    p->memoryTypeCount = p->memoryHeapCount = 1;
    p->memoryTypes[0].propertyFlags = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
    p->memoryHeaps[0] = (VkMemoryHeap){ 1u << 28, VK_MEMORY_HEAP_DEVICE_LOCAL_BIT };
}
static API VkResult VKAPI_CALL CreateDevice(VkPhysicalDevice pd, const VkDeviceCreateInfo *c, const VkAllocationCallbacks *a, VkDevice *out)
{
    (void)pd;
    pthread_mutex_lock(&mu); timeline = queue_need = 0; pthread_mutex_unlock(&mu);
    return CreateInstance((const void *)c, a, (VkInstance *)out);
}
static API void VKAPI_CALL GetDeviceQueue(VkDevice d, uint32_t f, uint32_t i, VkQueue *q) { (void)d; (void)f; (void)i; *q = (VkQueue)&the_queue; }
static uint64_t next_handle(void) { static uint64_t h = 0x1000; return __atomic_add_fetch(&h, 16, __ATOMIC_RELAXED); }
static API VkResult VKAPI_CALL CreateSemaphore(VkDevice d, const VkSemaphoreCreateInfo *c, const VkAllocationCallbacks *a, VkSemaphore *out) { (void)d; (void)c; (void)a; *out = (VkSemaphore)(uintptr_t)next_handle(); return VK_SUCCESS; }
static API VkResult VKAPI_CALL AllocateMemory(VkDevice d, const VkMemoryAllocateInfo *c, const VkAllocationCallbacks *a, VkDeviceMemory *out) { (void)d; (void)c; (void)a; *out = (VkDeviceMemory)(uintptr_t)next_handle(); return VK_SUCCESS; }
static API VkResult VKAPI_CALL GetMemoryFdKHR(VkDevice d, const VkMemoryGetFdInfoKHR *i, int *fd)
{
    (void)d; (void)i;
    *fd = memfd_create("env_gpu", MFD_CLOEXEC);
    return *fd >= 0 && !ftruncate(*fd, 4096) ? VK_SUCCESS : VK_ERROR_OUT_OF_HOST_MEMORY;
}
static API VkResult VKAPI_CALL CreateFence(VkDevice d, const VkFenceCreateInfo *c, const VkAllocationCallbacks *a, VkFence *out)
{
    (void)d; (void)c; (void)a;
    *out = (VkFence)(uintptr_t)calloc(1, sizeof(struct fence));
    return VK_SUCCESS;
}
static API void VKAPI_CALL DestroyFence(VkDevice d, VkFence f, const VkAllocationCallbacks *a) { (void)d; (void)a; free((void *)(uintptr_t)f); }
static VkResult state(const struct fence *f) { return timeline == 666 ? VK_ERROR_DEVICE_LOST : f->submitted && timeline >= f->need ? VK_SUCCESS : VK_NOT_READY; }
static API VkResult VKAPI_CALL GetFenceStatus(VkDevice d, VkFence f)
{
    (void)d;
    pthread_mutex_lock(&mu);
    VkResult r = state((struct fence *)(uintptr_t)f);
    pthread_mutex_unlock(&mu);
    return r;
}
static API VkResult VKAPI_CALL WaitForFences(VkDevice d, uint32_t n, const VkFence *f, VkBool32 all, uint64_t timeout)
{
    (void)d; (void)n; (void)all;
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    if (timeout > 100000000000ull) timeout = 100000000000ull;
    t.tv_sec += (time_t)(timeout / 1000000000); t.tv_nsec += (long)(timeout % 1000000000);
    if (t.tv_nsec >= 1000000000) { t.tv_nsec -= 1000000000; t.tv_sec++; }
    VkResult r;
    pthread_mutex_lock(&mu);
    while ((r = state((struct fence *)(uintptr_t)f[0])) == VK_NOT_READY)
        if (pthread_cond_clockwait(&cv, &mu, CLOCK_MONOTONIC, &t)) { r = VK_TIMEOUT; break; }
    pthread_mutex_unlock(&mu);
    return r;
}
static API VkResult VKAPI_CALL QueueWaitIdle(VkQueue q)
{
    (void)q;
    pthread_mutex_lock(&mu);
    while (timeline < queue_need) pthread_cond_wait(&cv, &mu);
    VkResult r = timeline == 666 ? VK_ERROR_DEVICE_LOST : VK_SUCCESS;
    pthread_mutex_unlock(&mu);
    return r;
}
static API VkResult VKAPI_CALL SignalSemaphore(VkDevice d, const VkSemaphoreSignalInfo *i)
{
    (void)d;
    pthread_mutex_lock(&mu);
    timeline = i->value;
    pthread_cond_broadcast(&cv);
    pthread_mutex_unlock(&mu);
    return VK_SUCCESS;
}
static void submitted(uint64_t need, VkFence f)
{
    pthread_mutex_lock(&mu);
    if (need > queue_need) queue_need = need;
    if (f) { ((struct fence *)(uintptr_t)f)->submitted = 1; ((struct fence *)(uintptr_t)f)->need = queue_need; }
    pthread_cond_broadcast(&cv);
    pthread_mutex_unlock(&mu);
}
static API VkResult VKAPI_CALL QueueSubmit(VkQueue q, uint32_t n, const VkSubmitInfo *s, VkFence f)
{
    (void)q;
    uint64_t need = 0;
    for (uint32_t i = 0; i < n; i++)
        for (const VkBaseInStructure *p = s[i].pNext; p; p = p->pNext)
            if (p->sType == VK_STRUCTURE_TYPE_TIMELINE_SEMAPHORE_SUBMIT_INFO) need = ((const VkTimelineSemaphoreSubmitInfo *)p)->pWaitSemaphoreValues[0];
    submitted(need, f);
    return VK_SUCCESS;
}
static API VkResult VKAPI_CALL QueueSubmit2(VkQueue q, uint32_t n, const VkSubmitInfo2 *s, VkFence f)
{
    (void)q;
    submitted(n && s[0].waitSemaphoreInfoCount ? s[0].pWaitSemaphoreInfos[0].value : 0, f);
    return VK_SUCCESS;
}

static PFN_vkGetInstanceProcAddr lavapipe;   /* EGP_ICD=nodevice, noenum */
static const char *broken = "", *passing = "";
static API VkResult VKAPI_CALL NoMemory(void) { return VK_ERROR_OUT_OF_HOST_MEMORY; }
__attribute__((constructor)) static void init(void)
{
    char cmd[4096];
    FILE *f = fopen("/proc/self/cmdline", "r");
    size_t len = f ? fread(cmd, 1, sizeof cmd, f) : 0;
    if (f) fclose(f);
    if (memmem(cmd, len, "--vk-devices", 12)) {
        if (getenv("EGP_PASSING")) passing = getenv("EGP_PASSING");
        if (getenv("EGP_ASKED") && (f = fopen(getenv("EGP_ASKED"), "a"))) { fputc('x', f); fclose(f); }
    }
    const char *m = getenv("EGP_ICD");
    broken = !m ? "" : !strcmp(m, "nodevice") ? "vkCreateDevice" : !strcmp(m, "noenum") ? "vkEnumeratePhysicalDevices" : "";
    void *l = *broken ? dlopen("libvulkan_lvp.so", RTLD_NOW) : NULL;
    if (l) lavapipe = (PFN_vkGetInstanceProcAddr)dlsym(l, "vk_icdGetInstanceProcAddr");
    VkResult (*v)(uint32_t *) = l ? (VkResult (*)(uint32_t *))dlsym(l, "vk_icdNegotiateLoaderICDInterfaceVersion") : NULL;
    uint32_t n = 4;
    if (v) v(&n);
}
static PFN_vkVoidFunction find(const char *name)
{
    static const struct { const char *name; PFN_vkVoidFunction fn; } tab[] = {
#define T(f) { "vk" #f, (PFN_vkVoidFunction)f },
        T(EnumerateInstanceExtensionProperties) T(EnumerateDeviceExtensionProperties) T(EnumerateInstanceVersion) T(CreateInstance) T(DestroyInstance)
        T(EnumeratePhysicalDevices) T(EnumeratePhysicalDeviceGroups) T(GetPhysicalDeviceProperties) T(GetPhysicalDeviceProperties2)
        T(GetPhysicalDeviceQueueFamilyProperties) T(GetPhysicalDeviceMemoryProperties) T(CreateDevice) T(GetDeviceQueue) T(CreateSemaphore) T(AllocateMemory)
        T(GetMemoryFdKHR) T(CreateFence) T(DestroyFence) T(GetFenceStatus) T(WaitForFences) T(QueueWaitIdle) T(SignalSemaphore) T(QueueSubmit) T(QueueSubmit2)
#undef T
        { "vkDestroyDevice", (PFN_vkVoidFunction)DestroyInstance }, { "vkEnumeratePhysicalDeviceGroupsKHR", (PFN_vkVoidFunction)EnumeratePhysicalDeviceGroups },
        { "vkGetPhysicalDeviceProperties2KHR", (PFN_vkVoidFunction)GetPhysicalDeviceProperties2 }, { "vkQueueSubmit2KHR", (PFN_vkVoidFunction)QueueSubmit2 },
        { "vkSignalSemaphoreKHR", (PFN_vkVoidFunction)SignalSemaphore },
    };
    for (size_t i = 0; i < sizeof tab / sizeof *tab; i++) if (!strcmp(tab[i].name, name)) return tab[i].fn;
    return NULL;
}
static API PFN_vkVoidFunction VKAPI_CALL GetDeviceProcAddr(VkDevice d, const char *name) { (void)d; PFN_vkVoidFunction f = find(name); return f ? f : (PFN_vkVoidFunction)Nothing; }
EXPORT API PFN_vkVoidFunction VKAPI_CALL vk_icdGetInstanceProcAddr(VkInstance i, const char *name)
{
    if (!strcmp(name, passing)) return (PFN_vkVoidFunction)NoMemory;
    if (*broken) return !lavapipe ? NULL : i && !strcmp(name, broken) ? (PFN_vkVoidFunction)Fail : lavapipe(i, name);
    if (!strcmp(name, "vkGetDeviceProcAddr")) return (PFN_vkVoidFunction)GetDeviceProcAddr;
    PFN_vkVoidFunction f = find(name);
    return f || !i ? f : (PFN_vkVoidFunction)Nothing;
}
EXPORT API VkResult VKAPI_CALL vk_icdNegotiateLoaderICDInterfaceVersion(uint32_t *v) { if (*v > 4) *v = 4; return VK_SUCCESS; }

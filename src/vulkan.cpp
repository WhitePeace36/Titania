/*
 * vulkan-1.dll / winevulkan.dll for PE code (DXVK, VKD3D-Proton, native Vulkan games).
 *
 * - Every command gets a generated ms_abi thunk (build/vk_thunks.c) that forwards to the host
 *   Vulkan loader; struct layouts are identical on x86-64.
 * - VK_KHR_win32_surface is implemented on top of VK_KHR_wayland_surface: the HWND's Vulkan
 *   subsurface is handed to Mesa's WSI, so presentation is zero-copy (no blits, no X11).
 *   Without a compositor, VK_EXT_headless_surface is used (useful for CI and benchmarks).
 * - Linux-only extensions are hidden, VK_KHR_win32_surface is advertised instead, and
 *   currentExtent is reported as the client size like Windows drivers do.
 */
#include "amd_gpu.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "display.h"
#include "user.h"
#include "xwindow.h"
#include "frame_trace.h"
#include "util/drm_ioctl.h"
#include "util/ascii.h"
#include "util/handle_rights.h"
#include "util/guest_copy.h"
#include "util/guest_array.h"
#include "util/guest_probe.h"
#include "util/guest_raise.h"
#include "util/peek_len.h"
#include "util/named_object.h"
#include "util/nosuspend.h"
#include "util/unwind_undo.h"
#include "util/unwind_lock.h"
#include "util/code_ptr.h"
#include "util/io_threads.h"
#include "util/plain_lock.h"
#include "util/poll_eintr.h"
#include "util/open_eintr.h"
#include "util/retire_drain.h"
#include "util/rwlock.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include <algorithm>
#include <atomic>
#include <climits>
#include <deque>
#include <new>
#include <optional>
#include <string>
#include <sys/mman.h>
#include <tuple>
#include <unistd.h>
#include <unordered_map>
#include <vector>
extern __thread bool tt_unwind_ending;
#define VK_NO_PROTOTYPES
#define VK_USE_PLATFORM_WAYLAND_KHR
#include <vulkan/vulkan.h>
#include "vk_gamma.h"
#include <dlfcn.h>
#include <drm/drm.h>
#include <errno.h>
#include <fcntl.h>
#ifndef __x86_64__
#include <malloc.h>
#include <sys/mman.h>
#endif
#include <linux/futex.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include "vulkan32.h"      /* 32-bit: struct conversion declarations */
#include "vk_thunks.inc"
#define VK32_IMPLEMENTATION
#include "vulkan32.h"

struct vk_nosuspend {
    __attribute__((always_inline)) vk_nosuspend() { tt_nosuspend_enter(); }
    __attribute__((always_inline)) ~vk_nosuspend() { tt_nosuspend_leave(); }
};
/* Zero-syscall, non-clamped page probes (safe for both guest pointers and host-stack internal callers on i386). */
static inline bool vk_can_read(const void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    if (last < a) return false;
    uint8_t b;
    for (;; a = (a | 4095u) + 1) {
        if (!tt_peek_u8((const void *)a, &b)) return false;
        if ((a | 4095u) >= last) return true;
    }
}
static inline bool vk_can_write(void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    if (last < a) return false;
    for (;; a = (a | 4095u) + 1) {
        if (!tt_touch_write_byte((void *)a)) return false;
        if ((a | 4095u) >= last) return true;
    }
}
template <typename T> static inline bool vk_read_val(const T *p, T *out)
{
    if (!p || (uintptr_t)p + sizeof(T) - 1 < (uintptr_t)p) return false;
    return tt_peek_copy(out, p, sizeof(T));
}
template <typename T> static inline bool vk_can_read_array(const T *p, size_t count)
{
    if (!count) return true;
    size_t bytes = 0;
    return p && tt::checked_mul(count, sizeof(T), &bytes) && vk_can_read(p, bytes);
}
template <typename T> static inline bool vk_can_write_array(T *p, size_t count)
{
    if (!count) return true;
    size_t bytes = 0;
    return p && tt::checked_mul(count, sizeof(T), &bytes) && vk_can_write(p, bytes);
}
static inline bool vk_cstr_readable(const char *s)
{
    return s && tt_peek_len(s, nullptr);
}
static inline bool vk_copy_proc_name(const char *name, char *buf, size_t cap)
{
    if (!name) return false;
    for (size_t i = 0; i < cap; i++) {
        uint8_t ch = 0;
        if (!tt_peek_u8(name + i, &ch)) return false;
        buf[i] = (char)ch;
        if (!ch) return true;
    }
    return false;
}
static size_t ext_pnext_node_size(VkStructureType t);
static bool vk_pnext_readable(const void *head);
static VKT_WINAPI bool vk_pnext_writable(void *head);
template <typename B> static bool ext_append_cloned_pnext(const VkBaseInStructure *s, B &bufs, const void ***tail);
template <typename D>
static inline bool vk_try_opt_deque_init(std::optional<D> &opt)
{
    if (opt) return true;
    using T = typename D::value_type;
    constexpr size_t chunk_bytes = sizeof(T) > 512u ? sizeof(T) : 512u;
    if (!tt::try_alloc_probe(chunk_bytes + 16u * sizeof(void *))) return false;
    opt.emplace();
    return true;
}

static void *libvk;
static PFN_vkGetInstanceProcAddr host_gipa;
static pthread_mutex_t vk_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t vk_reg_gen = 0;
struct live_inst_entry {
    VkInstance inst;
    PFN_vkGetPhysicalDeviceWaylandPresentationSupportKHR wayland_present_support;
    uint8_t d3d;   /* 1: DXVK, 2: VKD3D-Proton (flip-model only) */
    uint64_t gen;
};
template <typename T, typename Tag>
struct vk_lazy_storage {
    static inline T *ptr = nullptr;
    static WINAPI __attribute__((noinline, cold)) T *init_cold(void)
    {
        alignas(T) static unsigned char buf[sizeof(T)];
        static T *v = new (buf) T();
        __atomic_store_n(&ptr, v, __ATOMIC_RELEASE);
        return v;
    }
    static inline T *get(void)
    {
        T *p = __atomic_load_n(&ptr, __ATOMIC_ACQUIRE);
        return __builtin_expect(p != nullptr, 1) ? p : init_cold();
    }
};
static std::vector<live_inst_entry> *live_instances(void)
{
    struct tag {};
    return vk_lazy_storage<std::vector<live_inst_entry>, tag>::get();
}
static std::unordered_map<VkPhysicalDevice, VkInstance> *phys_dev_insts(void)
{
    struct tag {};
    return vk_lazy_storage<std::unordered_map<VkPhysicalDevice, VkInstance>, tag>::get();
}
/* Direct single-ICD device dispatch with automatic multi-ICD downgrade.
 * In single-ICD processes (the 99.9% case, including multiple VkDevices on the same ICD),
 * *real holds the direct ICD pointer returned by vkGetDeviceProcAddr (bypassing libvulkan.so.1's
 * loader trampoline). If a second device belongs to a different ICD or resolves a different
 * pointer for the same command, *real cleanly downgrades to the loader trampoline (when one
 * exists) or to the cold SysV dispatcher (tt_vk_disp_<name> or tt_vk_spec_disp_<name>, which
 * reads a lock-free 2-slot seqlock cache ahead of vk_lock). */
enum { DEV_INIT = 0, DEV_DIRECT = 1, DEV_MULTI_TRAMP = 2, DEV_MULTI_DISP = 3 };
struct dev_fn_entry { void *key; int idx; void *fn; };
struct live_dev_entry { void *key; VkDevice dev; };
struct dev_disp_cache { uint32_t seq; void *key[2]; void *fn[2]; };
static std::vector<dev_fn_entry> *dev_fns(void)
{
    struct tag {};
    return vk_lazy_storage<std::vector<dev_fn_entry>, tag>::get();
}
static std::vector<live_dev_entry> *live_devs(void)
{
    struct tag {};
    return vk_lazy_storage<std::vector<live_dev_entry>, tag>::get();
}
static uint8_t dev_state[TT_VK_NFUNCS];
static void *dev_direct_fn[TT_VK_NFUNCS];
static void *special_disp[TT_VK_NFUNCS];
static dev_disp_cache dev_cache[TT_VK_NFUNCS];
static void *first_icd_probe[2];
static bool have_icd_probe;
static bool multi_icd_process;
static int live_devices;

static PFN_vkEnumeratePhysicalDevices host_vkEnumeratePhysicalDevices;
static PFN_vkEnumeratePhysicalDeviceGroups host_vkEnumeratePhysicalDeviceGroups;
static PFN_vkEnumeratePhysicalDeviceGroupsKHR host_vkEnumeratePhysicalDeviceGroupsKHR;
static PFN_vkDestroyPipeline host_vkDestroyPipeline;
static PFN_vkDestroyImage host_vkDestroyImage;
static PFN_vkCmdCopyImageToBuffer host_vkCmdCopyImageToBuffer;
static PFN_vkCmdCopyImageToBuffer2 host_vkCmdCopyImageToBuffer2;
static PFN_vkCmdCopyImageToBuffer2KHR host_vkCmdCopyImageToBuffer2KHR;
static PFN_vkGetDeviceQueue host_vkGetDeviceQueue;
static PFN_vkGetDeviceQueue2 host_vkGetDeviceQueue2;
static PFN_vkGetSemaphoreCounterValue host_vkGetSemaphoreCounterValue;
static PFN_vkGetSemaphoreCounterValueKHR host_vkGetSemaphoreCounterValueKHR;
static PFN_vkSignalSemaphore host_vkSignalSemaphore;
static PFN_vkSignalSemaphoreKHR host_vkSignalSemaphoreKHR;
static PFN_vkWaitSemaphores host_vkWaitSemaphores;
static PFN_vkWaitSemaphoresKHR host_vkWaitSemaphoresKHR;
static int idx_vkEnumeratePhysicalDevices = -1;
static int idx_vkEnumeratePhysicalDeviceGroups = -1;
static int idx_vkEnumeratePhysicalDeviceGroupsKHR = -1;
static int idx_vkDestroyPipeline = -1;
static int idx_vkDestroyImage = -1;
static int idx_vkCmdCopyImageToBuffer = -1;
static int idx_vkCmdCopyImageToBuffer2 = -1;
static int idx_vkCmdCopyImageToBuffer2KHR = -1;
static int idx_vkGetDeviceQueue = -1;
static int idx_vkGetDeviceQueue2 = -1;
static int idx_vkGetSemaphoreCounterValue = -1;
static int idx_vkGetSemaphoreCounterValueKHR = -1;
static int idx_vkSignalSemaphore = -1;
static int idx_vkSignalSemaphoreKHR = -1;
static int idx_vkWaitSemaphores = -1;
static int idx_vkWaitSemaphoresKHR = -1;
static VkResult tt_wrap_vkGetSemaphoreCounterValue(VkDevice dev, VkSemaphore sem, uint64_t *pValue);
static VkResult tt_wrap_vkGetSemaphoreCounterValueKHR(VkDevice dev, VkSemaphore sem, uint64_t *pValue);
static VkResult tt_wrap_vkSignalSemaphore(VkDevice dev, const VkSemaphoreSignalInfo *pSignalInfo);
static VkResult tt_wrap_vkSignalSemaphoreKHR(VkDevice dev, const VkSemaphoreSignalInfo *pSignalInfo);
static VkResult tt_wrap_vkWaitSemaphores(VkDevice dev, const VkSemaphoreWaitInfo *pWaitInfo, uint64_t timeout);
static VkResult tt_wrap_vkWaitSemaphoresKHR(VkDevice dev, const VkSemaphoreWaitInfo *pWaitInfo, uint64_t timeout);

static std::unordered_map<VkQueue, VkDevice> *queue_devs(void)
{
    struct tag {};
    return vk_lazy_storage<std::unordered_map<VkQueue, VkDevice>, tag>::get();
}
static void tt_wrap_vkGetDeviceQueue(VkDevice dev, uint32_t qfi, uint32_t qi, VkQueue *pQueue)
{
    PFN_vkGetDeviceQueue fn = __atomic_load_n(&host_vkGetDeviceQueue, __ATOMIC_ACQUIRE);
    if (!fn || !dev || !pQueue || !vk_can_write(pQueue, sizeof *pQueue)) return;
    VkQueue q = VK_NULL_HANDLE;
    { vk_nosuspend ns; fn(dev, qfi, qi, &q); }
    if (q) {
        tt::SysvScopedLock l(vk_lock);
        auto *m = queue_devs();
        if (m->find(q) != m->end() || tt::try_hash_insert_probe(*m))
            (*m)[q] = dev;
    }
    (void)tt_poke_copy(pQueue, &q, sizeof q);
}
static void tt_wrap_vkGetDeviceQueue2(VkDevice dev, const VkDeviceQueueInfo2 *pQueueInfo, VkQueue *pQueue)
{
    PFN_vkGetDeviceQueue2 fn = __atomic_load_n(&host_vkGetDeviceQueue2, __ATOMIC_ACQUIRE);
    if (!fn || !dev || !pQueue || !vk_can_write(pQueue, sizeof *pQueue)) return;
    VkDeviceQueueInfo2 qi_snap;
    if (!pQueueInfo || !vk_read_val(pQueueInfo, &qi_snap) ||
        (qi_snap.pNext && !vk_pnext_readable(qi_snap.pNext)))
        return;
    VkQueue q = VK_NULL_HANDLE;
    { vk_nosuspend ns; fn(dev, &qi_snap, &q); }
    if (q) {
        tt::SysvScopedLock l(vk_lock);
        auto *m = queue_devs();
        if (m->find(q) != m->end() || tt::try_hash_insert_probe(*m))
            (*m)[q] = dev;
    }
    (void)tt_poke_copy(pQueue, &q, sizeof q);
}

/* Track multi-planar VkImages per device dispatch key so out-of-range PLANE_1/PLANE_2 copy regions
 * (e.g. DXVK reading back a single-plane format-converted D3D9 NV12 surface) cannot dereference
 * NULL planes[1].bo in Mesa lavapipe. Purged on vkDestroyImage and vkDestroyDevice. */
struct multiplanar_image_key {
    void *dev_key;
    uint64_t img;
    bool operator==(const multiplanar_image_key &o) const { return dev_key == o.dev_key && img == o.img; }
};
struct multiplanar_image_key_hash {
    size_t operator()(const multiplanar_image_key &k) const
    {
        uint64_t h = k.img ^ ((uint64_t)(uintptr_t)k.dev_key * 0x9e3779b97f4a7c15ULL);
        return (size_t)(h ^ (h >> 32));
    }
};
struct vk_handle_bloom {
    static constexpr uint32_t BITS  = 4096u;
    static constexpr uint32_t WORDS = BITS / 64u;
    static constexpr uint32_t MASK  = BITS - 1u;
    uint32_t count = 0;
    uint64_t bits[WORDS] = {};
    uint32_t ref[BITS] = {};

    static inline void hash_pair(uint64_t h, uint32_t *b1, uint32_t *b2)
    {
        uint64_t x = h * 0x9e3779b97f4a7c15ull;
        x ^= x >> 33;
        x *= 0xff51afd7ed558ccdull;
        x ^= x >> 33;
        *b1 = (uint32_t)(x & MASK);
        *b2 = (uint32_t)((x >> 16) & MASK);
    }
    inline bool any() const
    {
        return __atomic_load_n(&count, __ATOMIC_ACQUIRE) != 0;
    }
    inline bool may_match_unchecked(uint64_t h) const
    {
        uint32_t b1, b2;
        hash_pair(h, &b1, &b2);
        return ((__atomic_load_n(&bits[b1 >> 6], __ATOMIC_ACQUIRE) >> (b1 & 63u)) & 1u) != 0 &&
               ((__atomic_load_n(&bits[b2 >> 6], __ATOMIC_ACQUIRE) >> (b2 & 63u)) & 1u) != 0;
    }
    inline bool may_match(uint64_t h) const
    {
        return any() && may_match_unchecked(h);
    }
    inline void add_locked(uint64_t h)
    {
        uint32_t b1, b2;
        hash_pair(h, &b1, &b2);
        if (ref[b1]++ == 0)
            __atomic_store_n(&bits[b1 >> 6], bits[b1 >> 6] | (1ull << (b1 & 63u)), __ATOMIC_RELEASE);
        if (ref[b2]++ == 0)
            __atomic_store_n(&bits[b2 >> 6], bits[b2 >> 6] | (1ull << (b2 & 63u)), __ATOMIC_RELEASE);
        __atomic_store_n(&count, count + 1u, __ATOMIC_RELEASE);
    }
    inline void remove_locked(uint64_t h)
    {
        uint32_t b1, b2;
        hash_pair(h, &b1, &b2);
        if (ref[b1] && --ref[b1] == 0)
            __atomic_store_n(&bits[b1 >> 6], bits[b1 >> 6] & ~(1ull << (b1 & 63u)), __ATOMIC_RELEASE);
        if (ref[b2] && --ref[b2] == 0)
            __atomic_store_n(&bits[b2 >> 6], bits[b2 >> 6] & ~(1ull << (b2 & 63u)), __ATOMIC_RELEASE);
        if (count)
            __atomic_store_n(&count, count - 1u, __ATOMIC_RELEASE);
    }
};
static vk_handle_bloom multiplanar_image_bloom;
static std::unordered_map<multiplanar_image_key, uint8_t, multiplanar_image_key_hash> *multiplanar_images(void)
{
    struct tag {};
    return vk_lazy_storage<std::unordered_map<multiplanar_image_key, uint8_t, multiplanar_image_key_hash>, tag>::get();
}
static inline uint64_t vk_image_key(VkImage img)
{
    if constexpr (std::is_pointer_v<VkImage>) return (uint64_t)(uintptr_t)img;
    else return (uint64_t)img;
}
static inline void *vk_disp_key(void *dispatchable)
{
    return dispatchable ? *(void **)dispatchable : NULL;
}
static inline uint8_t vk_format_plane_count(VkFormat fmt)
{
    switch (fmt) {
    case VK_FORMAT_G8_B8_R8_3PLANE_420_UNORM:
    case VK_FORMAT_G8_B8_R8_3PLANE_422_UNORM:
    case VK_FORMAT_G8_B8_R8_3PLANE_444_UNORM:
    case VK_FORMAT_G10X6_B10X6_R10X6_3PLANE_420_UNORM_3PACK16:
    case VK_FORMAT_G10X6_B10X6_R10X6_3PLANE_422_UNORM_3PACK16:
    case VK_FORMAT_G10X6_B10X6_R10X6_3PLANE_444_UNORM_3PACK16:
    case VK_FORMAT_G12X4_B12X4_R12X4_3PLANE_420_UNORM_3PACK16:
    case VK_FORMAT_G12X4_B12X4_R12X4_3PLANE_422_UNORM_3PACK16:
    case VK_FORMAT_G12X4_B12X4_R12X4_3PLANE_444_UNORM_3PACK16:
    case VK_FORMAT_G16_B16_R16_3PLANE_420_UNORM:
    case VK_FORMAT_G16_B16_R16_3PLANE_422_UNORM:
    case VK_FORMAT_G16_B16_R16_3PLANE_444_UNORM:
        return 3;
    case VK_FORMAT_G8_B8R8_2PLANE_420_UNORM:
    case VK_FORMAT_G8_B8R8_2PLANE_422_UNORM:
    case VK_FORMAT_G10X6_B10X6R10X6_2PLANE_420_UNORM_3PACK16:
    case VK_FORMAT_G10X6_B10X6R10X6_2PLANE_422_UNORM_3PACK16:
    case VK_FORMAT_G12X4_B12X4R12X4_2PLANE_420_UNORM_3PACK16:
    case VK_FORMAT_G12X4_B12X4R12X4_2PLANE_422_UNORM_3PACK16:
    case VK_FORMAT_G16_B16R16_2PLANE_420_UNORM:
    case VK_FORMAT_G16_B16R16_2PLANE_422_UNORM:
    case VK_FORMAT_G8_B8R8_2PLANE_444_UNORM:
    case VK_FORMAT_G10X6_B10X6R10X6_2PLANE_444_UNORM_3PACK16:
    case VK_FORMAT_G12X4_B12X4R12X4_2PLANE_444_UNORM_3PACK16:
    case VK_FORMAT_G16_B16R16_2PLANE_444_UNORM:
        return 2;
    default:
        return 1;
    }
}
[[gnu::noinline, gnu::cold]] static bool multiplanar_image_add(VkDevice dev, VkImage img, uint8_t planes)
{
    if (!dev) return true;
    uint64_t key = vk_image_key(img);
    tt::SysvScopedLock l(vk_lock);
    auto *m = multiplanar_images();
    multiplanar_image_key mk{ vk_disp_key(dev), key };
    auto it = m->find(mk);
    if (it != m->end()) { it->second = planes; return true; }
    if (!tt::try_hash_insert_probe(*m)) return false;
    m->emplace(mk, planes);
    multiplanar_image_bloom.add_locked(key);
    return true;
}
[[gnu::noinline, gnu::cold]] static void multiplanar_image_erase(VkDevice dev, VkImage img)
{
    if (!dev) return;
    uint64_t key = vk_image_key(img);
    tt::SysvScopedLock l(vk_lock);
    auto *m = multiplanar_images();
    if (m->erase(multiplanar_image_key{ vk_disp_key(dev), key }))
        multiplanar_image_bloom.remove_locked(key);
}
[[gnu::noinline, gnu::cold]] static void multiplanar_device_destroyed(VkDevice dev)
{
    if (!dev || !multiplanar_image_bloom.any()) return;
    void *dk = vk_disp_key(dev);
    tt::SysvScopedLock l(vk_lock);
    auto *m = multiplanar_images();
    for (auto it = m->begin(); it != m->end(); ) {
        if (it->first.dev_key == dk) {
            uint64_t key = it->first.img;
            it = m->erase(it);
            multiplanar_image_bloom.remove_locked(key);
        } else ++it;
    }
}
[[gnu::noinline, gnu::cold]] static uint8_t multiplanar_image_planes(VkCommandBuffer cb, VkImage img)
{
    if (!cb || !multiplanar_image_bloom.may_match(vk_image_key(img)))
        return 1;
    tt::SysvScopedLock l(vk_lock);
    auto *m = multiplanar_images();
    auto it = m->find(multiplanar_image_key{ vk_disp_key(cb), vk_image_key(img) });
    return it != m->end() ? it->second : 1;
}
static inline uint8_t aspect_plane_index(VkImageAspectFlags aspect)
{
    if (aspect & VK_IMAGE_ASPECT_PLANE_2_BIT) return 2;
    if (aspect & VK_IMAGE_ASPECT_PLANE_1_BIT) return 1;
    return 0;
}
static void tt_wrap_vkDestroyImage(VkDevice dev, VkImage img, const VkAllocationCallbacks *a)
{
    if (__builtin_expect(img != VK_NULL_HANDLE && multiplanar_image_bloom.may_match(vk_image_key(img)), 0))
        multiplanar_image_erase(dev, img);
    PFN_vkDestroyImage fn = __atomic_load_n(&host_vkDestroyImage, __ATOMIC_ACQUIRE);
    if (fn) { vk_nosuspend ns; fn(dev, img, a); }
}
[[gnu::noinline, gnu::cold]] static void copy_img_to_buf_filtered(
    PFN_vkCmdCopyImageToBuffer fn, VkCommandBuffer cb, VkImage src, VkImageLayout layout,
    VkBuffer dst, uint32_t count, const VkBufferImageCopy *regions)
{
    constexpr uint32_t kStack = 16u;
    size_t bytes = 0;
    if (!regions || !count ||
        !tt::checked_mul((size_t)count, sizeof(VkBufferImageCopy), &bytes) ||
        !vk_can_read(regions, bytes))
        return;
    VkBufferImageCopy stack_buf[kStack];
    VkBufferImageCopy *heap_buf = count > kStack ? (VkBufferImageCopy *)malloc(bytes) : nullptr;
    if (count > kStack && !heap_buf) return;
    VkBufferImageCopy *valid = heap_buf ? heap_buf : stack_buf;
    uint8_t planes = multiplanar_image_planes(cb, src);
    uint32_t n = 0;
    for (uint32_t i = 0; i < count; i++) {
        if (aspect_plane_index(regions[i].imageSubresource.aspectMask) < planes)
            valid[n++] = regions[i];
    }
    if (n) { vk_nosuspend ns; fn(cb, src, layout, dst, n, valid); }
    free(heap_buf);
}
static void tt_wrap_vkCmdCopyImageToBuffer(VkCommandBuffer cb, VkImage src, VkImageLayout layout,
                                           VkBuffer dst, uint32_t count, const VkBufferImageCopy *regions)
{
    PFN_vkCmdCopyImageToBuffer fn = __atomic_load_n(&host_vkCmdCopyImageToBuffer, __ATOMIC_ACQUIRE);
    if (!fn) return;
    constexpr VkImageAspectFlags hi_planes = VK_IMAGE_ASPECT_PLANE_1_BIT | VK_IMAGE_ASPECT_PLANE_2_BIT;
    for (uint32_t i = 0; i < count && regions; i++) {
        if (__builtin_expect((regions[i].imageSubresource.aspectMask & hi_planes) != 0, 0)) {
            copy_img_to_buf_filtered(fn, cb, src, layout, dst, count, regions);
            return;
        }
    }
    { vk_nosuspend ns; fn(cb, src, layout, dst, count, regions); }
}
[[gnu::noinline, gnu::cold]] static void copy_img_to_buf2_filtered(
    PFN_vkCmdCopyImageToBuffer2 fn, VkCommandBuffer cb, const VkCopyImageToBufferInfo2 *info)
{
    constexpr uint32_t kStack = 16u;
    uint32_t count = info->regionCount;
    const VkBufferImageCopy2 *regions = info->pRegions;
    size_t bytes = 0;
    if (!regions || !count ||
        !tt::checked_mul((size_t)count, sizeof(VkBufferImageCopy2), &bytes) ||
        !vk_can_read(regions, bytes))
        return;
    VkBufferImageCopy2 stack_buf[kStack];
    VkBufferImageCopy2 *heap_buf = count > kStack ? (VkBufferImageCopy2 *)malloc(bytes) : nullptr;
    if (count > kStack && !heap_buf) return;
    VkBufferImageCopy2 *valid = heap_buf ? heap_buf : stack_buf;
    uint8_t planes = multiplanar_image_planes(cb, info->srcImage);
    uint32_t n = 0;
    for (uint32_t i = 0; i < count; i++) {
        if (aspect_plane_index(regions[i].imageSubresource.aspectMask) < planes)
            valid[n++] = regions[i];
    }
    if (n) {
        VkCopyImageToBufferInfo2 copy = *info;
        copy.regionCount = n;
        copy.pRegions = valid;
        { vk_nosuspend ns; fn(cb, &copy); }
    }
    free(heap_buf);
}
static inline void wrap_copy_img_to_buf2_impl(PFN_vkCmdCopyImageToBuffer2 fn, VkCommandBuffer cb, const VkCopyImageToBufferInfo2 *info)
{
    if (!fn) return;
    if (info && info->pRegions) {
        constexpr VkImageAspectFlags hi_planes = VK_IMAGE_ASPECT_PLANE_1_BIT | VK_IMAGE_ASPECT_PLANE_2_BIT;
        for (uint32_t i = 0; i < info->regionCount; i++) {
            if (__builtin_expect((info->pRegions[i].imageSubresource.aspectMask & hi_planes) != 0, 0)) {
                copy_img_to_buf2_filtered(fn, cb, info);
                return;
            }
        }
    }
    { vk_nosuspend ns; fn(cb, info); }
}
static void tt_wrap_vkCmdCopyImageToBuffer2(VkCommandBuffer cb, const VkCopyImageToBufferInfo2 *info)
{
    wrap_copy_img_to_buf2_impl(__atomic_load_n(&host_vkCmdCopyImageToBuffer2, __ATOMIC_ACQUIRE), cb, info);
}
static void tt_wrap_vkCmdCopyImageToBuffer2KHR(VkCommandBuffer cb, const VkCopyImageToBufferInfo2 *info)
{
    wrap_copy_img_to_buf2_impl(__atomic_load_n(&host_vkCmdCopyImageToBuffer2KHR, __ATOMIC_ACQUIRE), cb, info);
}

/* Software CPU ICDs (e.g. Mesa lavapipe) execute submitted command buffers asynchronously on a
 * worker thread using raw pipeline pointers; drain the device before vkDestroyPipeline so callers
 * that destroy helper pipelines ahead of vkDeviceWaitIdle (such as DXVK's ~D3D9FormatHelper on NV12)
 * do not UAF in emit_compute_state(). Zero overhead on hardware GPUs (single relaxed atomic check). */
struct cpu_icd_dev_entry {
    VkDevice dev;
    PFN_vkDeviceWaitIdle wait_idle;
};
static uint32_t cpu_icd_dev_count;
static std::vector<cpu_icd_dev_entry> *cpu_icd_devs(void)
{
    struct tag {};
    return vk_lazy_storage<std::vector<cpu_icd_dev_entry>, tag>::get();
}
[[gnu::noinline, gnu::cold]] static bool cpu_icd_device_created(VkDevice dev, VkPhysicalDevice pd)
{
    if (!dev || !pd) return true;
    PFN_vkGetPhysicalDeviceProperties gprops = __atomic_load_n(&tt_real_vkGetPhysicalDeviceProperties, __ATOMIC_ACQUIRE);
    if (!gprops) return true;
    VkPhysicalDeviceProperties props = {};
    { vk_nosuspend ns; gprops(pd, &props); }
    if (props.deviceType != VK_PHYSICAL_DEVICE_TYPE_CPU) return true;
    PFN_vkGetDeviceProcAddr real_gdpa = __atomic_load_n(&tt_real_vkGetDeviceProcAddr, __ATOMIC_ACQUIRE);
    PFN_vkDeviceWaitIdle wi = NULL;
    if (real_gdpa) { vk_nosuspend ns; wi = (PFN_vkDeviceWaitIdle)real_gdpa(dev, "vkDeviceWaitIdle"); }
    if (!wi) wi = __atomic_load_n(&tt_real_vkDeviceWaitIdle, __ATOMIC_ACQUIRE);
    if (!wi) return true;
    tt::SysvScopedLock l(vk_lock);
    auto *v = cpu_icd_devs();
    if (!tt::try_vec_grow(*v, v->size() + 1u)) return false;
    v->push_back({ dev, wi });
    __atomic_add_fetch(&cpu_icd_dev_count, 1, __ATOMIC_RELEASE);
    return true;
}
[[gnu::noinline, gnu::cold]] static void cpu_icd_device_destroyed(VkDevice dev)
{
    if (!dev || __atomic_load_n(&cpu_icd_dev_count, __ATOMIC_RELAXED) == 0) return;
    tt::SysvScopedLock l(vk_lock);
    auto *v = cpu_icd_devs();
    for (size_t i = 0; i < v->size(); i++) {
        if ((*v)[i].dev == dev) {
            v->erase(v->begin() + (ptrdiff_t)i);
            __atomic_sub_fetch(&cpu_icd_dev_count, 1, __ATOMIC_RELEASE);
            break;
        }
    }
}
[[gnu::noinline, gnu::cold]] static void cpu_icd_wait_idle_before_destroy(VkDevice dev)
{
    PFN_vkDeviceWaitIdle wi = NULL;
    {
        tt::SysvScopedLock l(vk_lock);
        for (const auto &e : *cpu_icd_devs()) {
            if (e.dev == dev) { wi = e.wait_idle; break; }
        }
    }
    if (wi) wi(dev);
}
static void tt_wrap_vkDestroyPipeline(VkDevice dev, VkPipeline pipeline, const VkAllocationCallbacks *a)
{
    if (__builtin_expect(pipeline != VK_NULL_HANDLE && __atomic_load_n(&cpu_icd_dev_count, __ATOMIC_RELAXED) > 0, 0))
        cpu_icd_wait_idle_before_destroy(dev);
    PFN_vkDestroyPipeline fn = __atomic_load_n(&host_vkDestroyPipeline, __ATOMIC_ACQUIRE);
    if (fn) { vk_nosuspend ns; fn(dev, pipeline, a); }
}
#ifndef __x86_64__
static PFN_vkMapMemory host_vkMapMemory;
static PFN_vkMapMemory2 host_vkMapMemory2;
static PFN_vkMapMemory2KHR host_vkMapMemory2KHR;
static PFN_vkGetPhysicalDeviceMemoryProperties host_vkGetPhysicalDeviceMemoryProperties;
static PFN_vkGetPhysicalDeviceMemoryProperties2 host_vkGetPhysicalDeviceMemoryProperties2;
static PFN_vkGetPhysicalDeviceMemoryProperties2KHR host_vkGetPhysicalDeviceMemoryProperties2KHR;
static int idx_vkMapMemory = -1;
static int idx_vkMapMemory2 = -1;
static int idx_vkMapMemory2KHR = -1;
static int idx_vkGetPhysicalDeviceMemoryProperties = -1;
static int idx_vkGetPhysicalDeviceMemoryProperties2 = -1;
static int idx_vkGetPhysicalDeviceMemoryProperties2KHR = -1;

/* Mesa Lavapipe on 32-bit can return VK_SUCCESS with *ppData == MAP_FAILED ((void*)-1) when mmap fails under VA exhaustion. */
static VkResult tt_wrap_vkMapMemory(VkDevice dev, VkDeviceMemory mem, VkDeviceSize off, VkDeviceSize sz, VkMemoryMapFlags flags, void **ppData)
{
    PFN_vkMapMemory fn = __atomic_load_n(&host_vkMapMemory, __ATOMIC_ACQUIRE);
    if (!fn) return VK_ERROR_INITIALIZATION_FAILED;
    if (!ppData || !vk_can_write(ppData, sizeof *ppData)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    void *local_p = NULL;
    VkResult r;
    { vk_nosuspend ns; r = fn(dev, mem, off, sz, flags, &local_p); }
    if (__builtin_expect(r == VK_SUCCESS && local_p == MAP_FAILED, 0)) {
        void *nil = NULL;
        tt_poke_copy(ppData, &nil, sizeof nil);
        return VK_ERROR_MEMORY_MAP_FAILED;
    }
    if (r == VK_SUCCESS && !tt_poke_copy(ppData, &local_p, sizeof local_p)) {
        if (auto ufn = __atomic_load_n(&tt_real_vkUnmapMemory, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; ufn(dev, mem); }
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    return r;
}
static VkResult tt_wrap_vkMapMemory2(VkDevice dev, const VkMemoryMapInfo *info, void **ppData)
{
    PFN_vkMapMemory2 fn = __atomic_load_n(&host_vkMapMemory2, __ATOMIC_ACQUIRE);
    if (!fn) return VK_ERROR_INITIALIZATION_FAILED;
    VkMemoryMapInfo info_snap;
    if (!info || !vk_read_val(info, &info_snap) || (info_snap.pNext && !vk_pnext_readable(info_snap.pNext)) ||
        !ppData || !vk_can_write(ppData, sizeof *ppData))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    void *local_p = NULL;
    VkResult r;
    { vk_nosuspend ns; r = fn(dev, &info_snap, &local_p); }
    if (__builtin_expect(r == VK_SUCCESS && local_p == MAP_FAILED, 0)) {
        void *nil = NULL;
        tt_poke_copy(ppData, &nil, sizeof nil);
        return VK_ERROR_MEMORY_MAP_FAILED;
    }
    if (r == VK_SUCCESS && !tt_poke_copy(ppData, &local_p, sizeof local_p)) {
        if (auto ufn = __atomic_load_n(&tt_real_vkUnmapMemory, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; ufn(dev, info_snap.memory); }
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    return r;
}
static VkResult tt_wrap_vkMapMemory2KHR(VkDevice dev, const VkMemoryMapInfoKHR *info, void **ppData)
{
    PFN_vkMapMemory2KHR fn = __atomic_load_n(&host_vkMapMemory2KHR, __ATOMIC_ACQUIRE);
    if (!fn) return VK_ERROR_INITIALIZATION_FAILED;
    VkMemoryMapInfoKHR info_snap;
    if (!info || !vk_read_val(info, &info_snap) || (info_snap.pNext && !vk_pnext_readable(info_snap.pNext)) ||
        !ppData || !vk_can_write(ppData, sizeof *ppData))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    void *local_p = NULL;
    VkResult r;
    { vk_nosuspend ns; r = fn(dev, &info_snap, &local_p); }
    if (__builtin_expect(r == VK_SUCCESS && local_p == MAP_FAILED, 0)) {
        void *nil = NULL;
        tt_poke_copy(ppData, &nil, sizeof nil);
        return VK_ERROR_MEMORY_MAP_FAILED;
    }
    if (r == VK_SUCCESS && !tt_poke_copy(ppData, &local_p, sizeof local_p)) {
        if (auto ufn = __atomic_load_n(&tt_real_vkUnmapMemory, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; ufn(dev, info_snap.memory); }
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    return r;
}
/* Non-LAA 32-bit processes only have 2 GiB VA space; cap purely HOST_VISIBLE heaps (e.g. Lavapipe's
 * 3 GiB unified heap and system GTT) so DXVK/VKD3D allocate smaller mapped chunks, while leaving
 * discrete ReBAR DEVICE_LOCAL VRAM heaps (which also expose a non-HOST_VISIBLE DEVICE_LOCAL type) uncapped. */
static void clamp_32bit_mem_props(VkPhysicalDeviceMemoryProperties *mp_dst, void *pNext)
{
    if (!mp_dst || tt_max_app_address() >= 0xFFFEFFFFu) return;
    VkPhysicalDeviceMemoryProperties mp;
    if (!vk_read_val(mp_dst, &mp)) return;
    static constexpr VkDeviceSize CAP = 256ull << 20;
    uint32_t host_vis_heaps = 0, dev_only_heaps = 0;
    uint32_t nt = mp.memoryTypeCount < VK_MAX_MEMORY_TYPES ? mp.memoryTypeCount : VK_MAX_MEMORY_TYPES;
    for (uint32_t i = 0; i < nt; i++) {
        uint32_t hi = mp.memoryTypes[i].heapIndex;
        if (hi >= VK_MAX_MEMORY_HEAPS) continue;
        VkMemoryPropertyFlags pf = mp.memoryTypes[i].propertyFlags;
        if (pf & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT)
            host_vis_heaps |= (1u << hi);
        else if (pf & VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT)
            dev_only_heaps |= (1u << hi);
    }
    uint32_t clamp_heaps = host_vis_heaps & ~dev_only_heaps;
    uint32_t nh = mp.memoryHeapCount < VK_MAX_MEMORY_HEAPS ? mp.memoryHeapCount : VK_MAX_MEMORY_HEAPS;
    bool mp_dirty = false;
    for (uint32_t i = 0; i < nh; i++) {
        if ((clamp_heaps & (1u << i)) && mp.memoryHeaps[i].size > CAP) {
            mp.memoryHeaps[i].size = CAP;
            mp_dirty = true;
        }
    }
    if (mp_dirty) tt_poke_copy(mp_dst, &mp, sizeof mp);
    VkBaseOutStructure *slow = (VkBaseOutStructure *)pNext;
    VkBaseOutStructure *fast = slow;
    bool adv = false;
    while (fast) {
        VkBaseOutStructure hdr;
        if (!vk_read_val(fast, &hdr)) break;
        if (hdr.sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MEMORY_BUDGET_PROPERTIES_EXT) {
            auto *bp_dst = (VkPhysicalDeviceMemoryBudgetPropertiesEXT *)fast;
            VkPhysicalDeviceMemoryBudgetPropertiesEXT bp;
            if (vk_read_val(bp_dst, &bp)) {
                bool bp_dirty = false;
                for (uint32_t i = 0; i < nh; i++) {
                    if (clamp_heaps & (1u << i)) {
                        if (bp.heapBudget[i] > CAP) { bp.heapBudget[i] = CAP; bp_dirty = true; }
                        if (bp.heapUsage[i] > bp.heapBudget[i]) { bp.heapUsage[i] = bp.heapBudget[i]; bp_dirty = true; }
                    }
                }
                if (bp_dirty) tt_poke_copy(bp_dst, &bp, sizeof bp);
            }
        }
        fast = hdr.pNext;
        if (adv && slow) {
            VkBaseOutStructure shdr;
            if (!vk_read_val(slow, &shdr)) break;
            slow = shdr.pNext;
            if (fast && fast == slow) break;
        }
        adv = !adv;
    }
}
static void tt_wrap_vkGetPhysicalDeviceMemoryProperties(VkPhysicalDevice pd, VkPhysicalDeviceMemoryProperties *mp)
{
    PFN_vkGetPhysicalDeviceMemoryProperties fn = __atomic_load_n(&host_vkGetPhysicalDeviceMemoryProperties, __ATOMIC_ACQUIRE);
    if (!fn || !mp || !vk_can_write(mp, sizeof *mp)) return;
    { vk_nosuspend ns; fn(pd, mp); }
    clamp_32bit_mem_props(mp, NULL);
}
static void tt_wrap_vkGetPhysicalDeviceMemoryProperties2(VkPhysicalDevice pd, VkPhysicalDeviceMemoryProperties2 *mp)
{
    PFN_vkGetPhysicalDeviceMemoryProperties2 fn = __atomic_load_n(&host_vkGetPhysicalDeviceMemoryProperties2, __ATOMIC_ACQUIRE);
    VkPhysicalDeviceMemoryProperties2 snap;
    if (!fn || !mp || !vk_can_write(mp, sizeof *mp) || !vk_read_val(mp, &snap) ||
        (snap.pNext && !vk_pnext_writable(snap.pNext)))
        return;
    { vk_nosuspend ns; fn(pd, mp); }
    clamp_32bit_mem_props(&mp->memoryProperties, snap.pNext);
}
static void tt_wrap_vkGetPhysicalDeviceMemoryProperties2KHR(VkPhysicalDevice pd, VkPhysicalDeviceMemoryProperties2KHR *mp)
{
    PFN_vkGetPhysicalDeviceMemoryProperties2KHR fn = __atomic_load_n(&host_vkGetPhysicalDeviceMemoryProperties2KHR, __ATOMIC_ACQUIRE);
    VkPhysicalDeviceMemoryProperties2KHR snap;
    if (!fn || !mp || !vk_can_write(mp, sizeof *mp) || !vk_read_val(mp, &snap) ||
        (snap.pNext && !vk_pnext_writable(snap.pNext)))
        return;
    { vk_nosuspend ns; fn(pd, mp); }
    clamp_32bit_mem_props(&mp->memoryProperties, snap.pNext);
}
#endif

static void phys_dev_record(VkInstance inst, const VkPhysicalDevice *pds, uint32_t count)
{
    if (!inst || !count || !vk_can_read_array(pds, count)) return;
    tt::guest_array<VkPhysicalDevice, 16> snap(count);
    if (!snap.p || !snap.read(pds, count)) return;
    {
        tt::SysvScopedLock l(vk_lock);
        auto *v = live_instances();
        bool alive = false;
        for (const auto &e : *v) if (e.inst == inst) { alive = true; break; }
        if (alive) {
            auto *m = phys_dev_insts();
            for (uint32_t i = 0; i < count; i++)
                if (snap.p[i] && (m->find(snap.p[i]) != m->end() || tt::try_hash_insert_probe(*m)))
                    (*m)[snap.p[i]] = inst;
        }
    }
}
extern "C" void tt_nostop_refresh(void);
static int vk_pd_pref_rank(VkInstance instance, VkPhysicalDevice pd, const tt_gpu_pref &pref)
{
    PFN_vkGetInstanceProcAddr gipa = __atomic_load_n(&host_gipa, __ATOMIC_ACQUIRE);
    if (!gipa) return 1;
    PFN_vkGetPhysicalDeviceProperties gp = NULL;
    { vk_nosuspend ns; gp = (PFN_vkGetPhysicalDeviceProperties)gipa(instance, "vkGetPhysicalDeviceProperties"); }
    if (!gp) return 1;
    VkPhysicalDeviceProperties props = {};
    VkPhysicalDevicePCIBusInfoPropertiesEXT pci = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PCI_BUS_INFO_PROPERTIES_EXT };
    bool have_pci = false;
    if (pref.mode == TT_GPU_PREF_PCI_BDF) {
        PFN_vkGetPhysicalDeviceProperties2 gp2 = NULL;
        PFN_vkEnumerateDeviceExtensionProperties edep = NULL;
        {
            vk_nosuspend ns;
            gp2 = (PFN_vkGetPhysicalDeviceProperties2)gipa(instance, "vkGetPhysicalDeviceProperties2");
            edep = (PFN_vkEnumerateDeviceExtensionProperties)gipa(instance, "vkEnumerateDeviceExtensionProperties");
        }
        if (gp2 && edep) {
            uint32_t ne = 0;
            VkResult nrc;
            { vk_nosuspend ns; nrc = edep(pd, NULL, &ne, NULL); }
            if (nrc == VK_SUCCESS && ne > 0) {
                size_t ext_bytes = 0;
                if (tt::checked_mul((size_t)ne, sizeof(VkExtensionProperties), &ext_bytes)) {
                    std::unique_ptr<VkExtensionProperties[]> exts(new (std::nothrow) VkExtensionProperties[ne]);
                    uint32_t cap = ne;
                    VkResult er = VK_ERROR_OUT_OF_HOST_MEMORY;
                    if (exts) { vk_nosuspend ns; er = edep(pd, NULL, &ne, exts.get()); }
                    if (exts && (er == VK_SUCCESS || er == VK_INCOMPLETE)) {
                        for (uint32_t i = 0; i < ne && i < cap; i++) {
                            if (!strcmp(exts[i].extensionName, VK_EXT_PCI_BUS_INFO_EXTENSION_NAME)) {
                                VkPhysicalDeviceProperties2 p2 = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2, &pci };
                                { vk_nosuspend ns; gp2(pd, &p2); }
                                props = p2.properties;
                                have_pci = true;
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    if (!have_pci) { vk_nosuspend ns; gp(pd, &props); }
    switch (pref.mode) {
    case TT_GPU_PREF_HIGH_PERFORMANCE:
        if (props.deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU) return 0;
        if (props.deviceType == VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU) return 1;
        if (props.deviceType == VK_PHYSICAL_DEVICE_TYPE_CPU) return 3;
        return 2;
    case TT_GPU_PREF_MINIMUM_POWER:
        if (props.deviceType == VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU) return 0;
        if (props.deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU) return 1;
        if (props.deviceType == VK_PHYSICAL_DEVICE_TYPE_CPU) return 3;
        return 2;
    case TT_GPU_PREF_PCI_BDF:
        return (have_pci && pci.pciDomain == pref.domain && pci.pciBus == pref.bus &&
                pci.pciDevice == pref.dev && pci.pciFunction == pref.func) ? 0 : 1;
    case TT_GPU_PREF_VEN_DEV:
        return (props.vendorID == pref.ven && props.deviceID == pref.dev_id) ? 0 : 1;
    default:
        return 0;
    }
}
static VkResult tt_wrap_vkEnumeratePhysicalDevices(VkInstance instance, uint32_t *count, VkPhysicalDevice *pds)
{
    PFN_vkEnumeratePhysicalDevices fn = __atomic_load_n(&host_vkEnumeratePhysicalDevices, __ATOMIC_ACQUIRE);
    if (!fn) return VK_ERROR_INITIALIZATION_FAILED;
    uint32_t cap = 0;
    if (!count || !vk_can_write(count, sizeof *count) || (pds && !tt_peek_copy(&cap, count, sizeof cap)))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (pds && cap && !vk_can_write_array(pds, cap))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    tt_gpu_pref pref = (pds && cap > 0) ? tt_gpu_preference_get() : tt_gpu_pref{};
    if (pref.mode != TT_GPU_PREF_NONE) {
        uint32_t total = 0;
        VkResult rc;
        { vk_nosuspend ns; rc = fn(instance, &total, NULL); }
        if (rc == VK_SUCCESS && total > 1) {
            size_t abytes = 0;
            std::unique_ptr<VkPhysicalDevice[]> all;
            if (tt::checked_mul((size_t)total, sizeof(VkPhysicalDevice), &abytes))
                all.reset(new (std::nothrow) VkPhysicalDevice[total]);
            if (all) {
                uint32_t acap = total;
                { vk_nosuspend ns; rc = fn(instance, &total, all.get()); }
                if (total > acap) total = acap;
                if ((rc == VK_SUCCESS || rc == VK_INCOMPLETE) && total > 0) {
                    std::vector<std::pair<int, VkPhysicalDevice>> ranked;
                    if (tt::try_vec_grow(ranked, total)) {
                        for (uint32_t i = 0; i < total; i++) ranked.emplace_back(vk_pd_pref_rank(instance, all[i], pref), all[i]);
                        std::stable_sort(ranked.begin(), ranked.end(), [](const auto &a, const auto &b) { return a.first < b.first; });
                        uint32_t n = cap < total ? cap : total;
                        for (uint32_t i = 0; i < n; i++) all[i] = ranked[i].second;
                        if ((n && !tt_poke_copy(pds, all.get(), (size_t)n * sizeof(VkPhysicalDevice))) ||
                            !tt_poke_copy(count, &n, sizeof n))
                            return VK_ERROR_OUT_OF_HOST_MEMORY;
                        tt_nostop_refresh();
                        phys_dev_record(instance, all.get(), n);
                        return (rc == VK_INCOMPLETE || n < total) ? VK_INCOMPLETE : VK_SUCCESS;
                    }
                }
            }
        }
    }
    uint32_t local_n = cap;
    tt::guest_array<VkPhysicalDevice, 16> local_pds(pds ? cap : 0);
    if (pds && cap && !local_pds.p) return VK_ERROR_OUT_OF_HOST_MEMORY;
    VkResult r;
    { vk_nosuspend ns; r = fn(instance, &local_n, pds ? (cap ? local_pds.p : local_pds.fixed) : NULL); }
    if (r == VK_SUCCESS || r == VK_INCOMPLETE) {
        uint32_t written = pds ? (local_n < cap ? local_n : cap) : 0;
        if ((written && !tt_poke_copy(pds, local_pds.p, (size_t)written * sizeof(VkPhysicalDevice))) ||
            !tt_poke_copy(count, &local_n, sizeof local_n))
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        tt_nostop_refresh();
        if (written) phys_dev_record(instance, local_pds.p, written);
        if (!pds && !local_n) tt_vk_failed(VK_ERROR_INITIALIZATION_FAILED);
    } else tt_vk_failed(r);
    return r;
}
/* the groups in the order of the GPU preference, as the devices above: a group counts as its best device. false: no preference, or not two groups */
static bool enum_pd_groups_ranked(PFN_vkEnumeratePhysicalDeviceGroups fn, VkInstance instance, uint32_t *count, uint32_t cap, VkPhysicalDeviceGroupProperties *groups, VkResult *r)
{
    tt_gpu_pref pref = (groups && cap > 0) ? tt_gpu_preference_get() : tt_gpu_pref{};
    uint32_t total = 0;
    if (pref.mode == TT_GPU_PREF_NONE) return false;
    VkResult grc;
    { vk_nosuspend ns; grc = fn(instance, &total, NULL); }
    if (grc != VK_SUCCESS || total < 2) return false;
    size_t abytes = 0;
    if (!tt::checked_mul((size_t)total, sizeof(VkPhysicalDeviceGroupProperties), &abytes)) return false;
    std::unique_ptr<VkPhysicalDeviceGroupProperties[]> all(new (std::nothrow) VkPhysicalDeviceGroupProperties[total]);
    if (!all) return false;
    for (uint32_t i = 0; i < total; i++)
        all[i] = VkPhysicalDeviceGroupProperties{ VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_GROUP_PROPERTIES, NULL, 0, {}, VK_FALSE };
    uint32_t acap = total;
    VkResult rc;
    { vk_nosuspend ns; rc = fn(instance, &total, all.get()); }
    if (total > acap) total = acap;
    if (rc < 0 || !total) return false;
    std::vector<std::pair<int, uint32_t>> ranked;
    if (!tt::try_vec_grow(ranked, total)) return false;
    for (uint32_t g = 0; g < total; g++) {
        int best = INT_MAX;
        for (uint32_t d = 0; d < all[g].physicalDeviceCount && d < VK_MAX_DEVICE_GROUP_SIZE; d++)
            best = std::min(best, vk_pd_pref_rank(instance, all[g].physicalDevices[d], pref));
        ranked.emplace_back(best, g);
    }
    std::sort(ranked.begin(), ranked.end());   /* the same rank: the driver's order */
    uint32_t n = std::min(cap, total);
    for (uint32_t i = 0; i < n; i++) {
        VkPhysicalDeviceGroupProperties cur = {};
        if (!tt_peek_copy(&cur, &groups[i], sizeof cur)) { *r = VK_ERROR_OUT_OF_HOST_MEMORY; return true; }
        VkPhysicalDeviceGroupProperties out_g = all[ranked[i].second];
        out_g.pNext = cur.pNext;
        if (!tt_poke_copy(&groups[i], &out_g, sizeof out_g)) { *r = VK_ERROR_OUT_OF_HOST_MEMORY; return true; }
    }
    if (!tt_poke_copy(count, &n, sizeof n)) { *r = VK_ERROR_OUT_OF_HOST_MEMORY; return true; }
    *r = n < total ? VK_INCOMPLETE : rc;
    return true;
}
static VkResult tt_wrap_enum_pd_groups_impl(PFN_vkEnumeratePhysicalDeviceGroups fn, VkInstance instance, uint32_t *count, VkPhysicalDeviceGroupProperties *groups)
{
    if (!fn) return VK_ERROR_INITIALIZATION_FAILED;
    uint32_t cap = 0;
    if (!count || !vk_can_write(count, sizeof *count) || (groups && !tt_peek_copy(&cap, count, sizeof cap)))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (groups && cap) {
        if (!vk_can_write_array(groups, cap)) return VK_ERROR_OUT_OF_HOST_MEMORY;
        for (uint32_t i = 0; i < cap; i++) {
            VkPhysicalDeviceGroupProperties g = {};
            if (!tt_peek_copy(&g, &groups[i], sizeof g) || (g.pNext && !vk_pnext_writable(g.pNext)))
                return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
    }
    VkResult r;
    if (!enum_pd_groups_ranked(fn, instance, count, cap, groups, &r)) {
        uint32_t local_n = cap;
        { vk_nosuspend ns; r = fn(instance, &local_n, groups); }
        if (r == VK_SUCCESS || r == VK_INCOMPLETE) {
            if (!tt_poke_copy(count, &local_n, sizeof local_n)) return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
    }
    if (r == VK_SUCCESS || r == VK_INCOMPLETE) {
        tt_nostop_refresh();
        uint32_t got = 0;
        if (groups && tt_peek_copy(&got, count, sizeof got) && got) {
            if (got > cap) got = cap;
            for (uint32_t g = 0; g < got; g++) {
                VkPhysicalDeviceGroupProperties gp = {};
                if (!tt_peek_copy(&gp, &groups[g], sizeof gp)) break;
                uint32_t n = gp.physicalDeviceCount;
                if (n > VK_MAX_DEVICE_GROUP_SIZE) n = VK_MAX_DEVICE_GROUP_SIZE;
                if (n) phys_dev_record(instance, gp.physicalDevices, n);
            }
        }
    }
    return r;
}
static VkResult tt_wrap_vkEnumeratePhysicalDeviceGroups(VkInstance instance, uint32_t *count, VkPhysicalDeviceGroupProperties *groups)
{
    return tt_wrap_enum_pd_groups_impl(__atomic_load_n(&host_vkEnumeratePhysicalDeviceGroups, __ATOMIC_ACQUIRE), instance, count, groups);
}
static VkResult tt_wrap_vkEnumeratePhysicalDeviceGroupsKHR(VkInstance instance, uint32_t *count, VkPhysicalDeviceGroupProperties *groups)
{
    return tt_wrap_enum_pd_groups_impl(__atomic_load_n(&host_vkEnumeratePhysicalDeviceGroupsKHR, __ATOMIC_ACQUIRE), instance, count, groups);
}

/* Cold per-device SysV dispatchers for level-2 SPECIAL commands in multi-ICD processes when no
 * loader trampoline is available. Single-ICD hot paths store the direct ICD pointer in tt_real_*
 * and never enter these dispatchers. */
#define TT_SPEC_DISP_RET(name, ret, harg, params, call) \
    static int spec_idx_##name = -1; \
    static __attribute__((cold)) ret tt_vk_spec_disp_##name params { \
        return ((PFN_##name)tt_vk_dev_dispatch((void *)harg, spec_idx_##name)) call; \
    }
#define TT_SPEC_DISP_VOID(name, harg, params, call) \
    static int spec_idx_##name = -1; \
    static __attribute__((cold)) void tt_vk_spec_disp_##name params { \
        ((PFN_##name)tt_vk_dev_dispatch((void *)harg, spec_idx_##name)) call; \
    }

TT_SPEC_DISP_RET(vkCreateSwapchainKHR, VkResult, d, (VkDevice d, const VkSwapchainCreateInfoKHR *ci, const VkAllocationCallbacks *a, VkSwapchainKHR *out), (d, ci, a, out))
TT_SPEC_DISP_VOID(vkDestroySwapchainKHR, d, (VkDevice d, VkSwapchainKHR s, const VkAllocationCallbacks *a), (d, s, a))
TT_SPEC_DISP_RET(vkGetSwapchainImagesKHR, VkResult, d, (VkDevice d, VkSwapchainKHR s, uint32_t *n, VkImage *imgs), (d, s, n, imgs))
TT_SPEC_DISP_RET(vkAcquireNextImageKHR, VkResult, d, (VkDevice d, VkSwapchainKHR s, uint64_t timeout, VkSemaphore sem, VkFence fence, uint32_t *idx), (d, s, timeout, sem, fence, idx))
TT_SPEC_DISP_RET(vkAcquireNextImage2KHR, VkResult, d, (VkDevice d, const VkAcquireNextImageInfoKHR *ai, uint32_t *idx), (d, ai, idx))
TT_SPEC_DISP_RET(vkQueuePresentKHR, VkResult, q, (VkQueue q, const VkPresentInfoKHR *pi), (q, pi))
TT_SPEC_DISP_RET(vkWaitForPresentKHR, VkResult, d, (VkDevice d, VkSwapchainKHR s, uint64_t id, uint64_t timeout), (d, s, id, timeout))
TT_SPEC_DISP_RET(vkWaitForPresent2KHR, VkResult, d, (VkDevice d, VkSwapchainKHR s, const VkPresentWait2InfoKHR *wi), (d, s, wi))
TT_SPEC_DISP_RET(vkGetSwapchainStatusKHR, VkResult, d, (VkDevice d, VkSwapchainKHR s), (d, s))
TT_SPEC_DISP_RET(vkReleaseSwapchainImagesKHR, VkResult, d, (VkDevice d, const VkReleaseSwapchainImagesInfoKHR *ri), (d, ri))
TT_SPEC_DISP_RET(vkReleaseSwapchainImagesEXT, VkResult, d, (VkDevice d, const VkReleaseSwapchainImagesInfoKHR *ri), (d, ri))
TT_SPEC_DISP_VOID(vkSetHdrMetadataEXT, d, (VkDevice d, uint32_t count, const VkSwapchainKHR *scs, const VkHdrMetadataEXT *md), (d, count, scs, md))
TT_SPEC_DISP_RET(vkGetCalibratedTimestampsKHR, VkResult, d, (VkDevice d, uint32_t n, const VkCalibratedTimestampInfoKHR *info, uint64_t *ts, uint64_t *dev_max), (d, n, info, ts, dev_max))
TT_SPEC_DISP_RET(vkGetCalibratedTimestampsEXT, VkResult, d, (VkDevice d, uint32_t n, const VkCalibratedTimestampInfoKHR *info, uint64_t *ts, uint64_t *dev_max), (d, n, info, ts, dev_max))
TT_SPEC_DISP_RET(vkSetSwapchainPresentTimingQueueSizeEXT, VkResult, d, (VkDevice d, VkSwapchainKHR s, uint32_t size), (d, s, size))
TT_SPEC_DISP_RET(vkGetSwapchainTimingPropertiesEXT, VkResult, d, (VkDevice d, VkSwapchainKHR s, VkSwapchainTimingPropertiesEXT *props, uint64_t *counter), (d, s, props, counter))
TT_SPEC_DISP_RET(vkGetSwapchainTimeDomainPropertiesEXT, VkResult, d, (VkDevice d, VkSwapchainKHR s, VkSwapchainTimeDomainPropertiesEXT *props, uint64_t *counter), (d, s, props, counter))
TT_SPEC_DISP_RET(vkGetPastPresentationTimingEXT, VkResult, d, (VkDevice d, const VkPastPresentationTimingInfoEXT *info, VkPastPresentationTimingPropertiesEXT *props), (d, info, props))
TT_SPEC_DISP_RET(vkCreateImage, VkResult, d, (VkDevice d, const VkImageCreateInfo *ci, const VkAllocationCallbacks *a, VkImage *out), (d, ci, a, out))
TT_SPEC_DISP_RET(vkCreateBuffer, VkResult, d, (VkDevice d, const VkBufferCreateInfo *ci, const VkAllocationCallbacks *a, VkBuffer *out), (d, ci, a, out))
TT_SPEC_DISP_RET(vkAllocateMemory, VkResult, d, (VkDevice d, const VkMemoryAllocateInfo *ai, const VkAllocationCallbacks *a, VkDeviceMemory *out), (d, ai, a, out))
TT_SPEC_DISP_VOID(vkFreeMemory, d, (VkDevice d, VkDeviceMemory m, const VkAllocationCallbacks *a), (d, m, a))
TT_SPEC_DISP_RET(vkCreateSemaphore, VkResult, d, (VkDevice d, const VkSemaphoreCreateInfo *ci, const VkAllocationCallbacks *a, VkSemaphore *out), (d, ci, a, out))
TT_SPEC_DISP_VOID(vkDestroySemaphore, d, (VkDevice d, VkSemaphore s, const VkAllocationCallbacks *a), (d, s, a))
TT_SPEC_DISP_RET(vkCreateFence, VkResult, d, (VkDevice d, const VkFenceCreateInfo *ci, const VkAllocationCallbacks *a, VkFence *out), (d, ci, a, out))
TT_SPEC_DISP_VOID(vkDestroyFence, d, (VkDevice d, VkFence f, const VkAllocationCallbacks *a), (d, f, a))
TT_SPEC_DISP_RET(vkQueueSubmit, VkResult, q, (VkQueue q, uint32_t count, const VkSubmitInfo *submits, VkFence fence), (q, count, submits, fence))
TT_SPEC_DISP_RET(vkQueueSubmit2, VkResult, q, (VkQueue q, uint32_t count, const VkSubmitInfo2 *submits, VkFence fence), (q, count, submits, fence))
TT_SPEC_DISP_RET(vkQueueSubmit2KHR, VkResult, q, (VkQueue q, uint32_t count, const VkSubmitInfo2 *submits, VkFence fence), (q, count, submits, fence))

#undef TT_SPEC_DISP_RET
#undef TT_SPEC_DISP_VOID

/* caller holds vk_lock; called once in vk_load().
 * Scans tt_vk_funcs[] linearly so sorted_funcs() is not initialized eagerly during vk_load()
 * (preserving lazy first-lookup initialization tested by vkinfo suspend-init). */
static void init_dispatch_tables_locked(void)
{
    auto bind_idx = [](const char *name) -> int {
        for (int i = 0; i < TT_VK_NFUNCS; i++)
            if (!strcmp(tt_vk_funcs[i].name, name)) return i;
        return -1;
    };
    idx_vkEnumeratePhysicalDevices = bind_idx("vkEnumeratePhysicalDevices");
    idx_vkEnumeratePhysicalDeviceGroups = bind_idx("vkEnumeratePhysicalDeviceGroups");
    idx_vkEnumeratePhysicalDeviceGroupsKHR = bind_idx("vkEnumeratePhysicalDeviceGroupsKHR");
    idx_vkDestroyPipeline = bind_idx("vkDestroyPipeline");
    idx_vkDestroyImage = bind_idx("vkDestroyImage");
    idx_vkCmdCopyImageToBuffer = bind_idx("vkCmdCopyImageToBuffer");
    idx_vkCmdCopyImageToBuffer2 = bind_idx("vkCmdCopyImageToBuffer2");
    idx_vkCmdCopyImageToBuffer2KHR = bind_idx("vkCmdCopyImageToBuffer2KHR");
    idx_vkGetDeviceQueue = bind_idx("vkGetDeviceQueue");
    idx_vkGetDeviceQueue2 = bind_idx("vkGetDeviceQueue2");
    idx_vkGetSemaphoreCounterValue = bind_idx("vkGetSemaphoreCounterValue");
    idx_vkGetSemaphoreCounterValueKHR = bind_idx("vkGetSemaphoreCounterValueKHR");
    idx_vkSignalSemaphore = bind_idx("vkSignalSemaphore");
    idx_vkSignalSemaphoreKHR = bind_idx("vkSignalSemaphoreKHR");
    idx_vkWaitSemaphores = bind_idx("vkWaitSemaphores");
    idx_vkWaitSemaphoresKHR = bind_idx("vkWaitSemaphoresKHR");
#ifndef __x86_64__
    idx_vkMapMemory = bind_idx("vkMapMemory");
    idx_vkMapMemory2 = bind_idx("vkMapMemory2");
    idx_vkMapMemory2KHR = bind_idx("vkMapMemory2KHR");
    idx_vkGetPhysicalDeviceMemoryProperties = bind_idx("vkGetPhysicalDeviceMemoryProperties");
    idx_vkGetPhysicalDeviceMemoryProperties2 = bind_idx("vkGetPhysicalDeviceMemoryProperties2");
    idx_vkGetPhysicalDeviceMemoryProperties2KHR = bind_idx("vkGetPhysicalDeviceMemoryProperties2KHR");
#endif
#define REG_SPEC_DISP(name) do { \
    int _i = bind_idx(#name); \
    if (_i >= 0) { spec_idx_##name = _i; special_disp[_i] = (void *)tt_vk_spec_disp_##name; } \
} while (0)
    REG_SPEC_DISP(vkCreateSwapchainKHR);
    REG_SPEC_DISP(vkDestroySwapchainKHR);
    REG_SPEC_DISP(vkGetSwapchainImagesKHR);
    REG_SPEC_DISP(vkAcquireNextImageKHR);
    REG_SPEC_DISP(vkAcquireNextImage2KHR);
    REG_SPEC_DISP(vkQueuePresentKHR);
    REG_SPEC_DISP(vkWaitForPresentKHR);
    REG_SPEC_DISP(vkWaitForPresent2KHR);
    REG_SPEC_DISP(vkGetSwapchainStatusKHR);
    REG_SPEC_DISP(vkReleaseSwapchainImagesKHR);
    REG_SPEC_DISP(vkReleaseSwapchainImagesEXT);
    REG_SPEC_DISP(vkSetHdrMetadataEXT);
    REG_SPEC_DISP(vkGetCalibratedTimestampsKHR);
    REG_SPEC_DISP(vkGetCalibratedTimestampsEXT);
    REG_SPEC_DISP(vkSetSwapchainPresentTimingQueueSizeEXT);
    REG_SPEC_DISP(vkGetSwapchainTimingPropertiesEXT);
    REG_SPEC_DISP(vkGetSwapchainTimeDomainPropertiesEXT);
    REG_SPEC_DISP(vkGetPastPresentationTimingEXT);
    REG_SPEC_DISP(vkCreateImage);
    REG_SPEC_DISP(vkCreateBuffer);
    REG_SPEC_DISP(vkAllocateMemory);
    REG_SPEC_DISP(vkFreeMemory);
    REG_SPEC_DISP(vkCreateSemaphore);
    REG_SPEC_DISP(vkDestroySemaphore);
    REG_SPEC_DISP(vkCreateFence);
    REG_SPEC_DISP(vkDestroyFence);
    REG_SPEC_DISP(vkQueueSubmit);
    REG_SPEC_DISP(vkQueueSubmit2);
    REG_SPEC_DISP(vkQueueSubmit2KHR);
#undef REG_SPEC_DISP
}
static inline void *disp_of(int idx)
{
    return tt_vk_funcs[idx].disp ? tt_vk_funcs[idx].disp : special_disp[idx];
}
/* caller holds vk_lock */
static void vk_store_real_locked(int idx, void *fn)
{
    if (idx == idx_vkEnumeratePhysicalDevices) {
        __atomic_store_n(&host_vkEnumeratePhysicalDevices, (PFN_vkEnumeratePhysicalDevices)fn, __ATOMIC_RELEASE);
        __atomic_store_n(tt_vk_funcs[idx].real, fn ? (void *)tt_wrap_vkEnumeratePhysicalDevices : NULL, __ATOMIC_RELEASE);
        return;
    }
    if (idx == idx_vkEnumeratePhysicalDeviceGroups) {
        __atomic_store_n(&host_vkEnumeratePhysicalDeviceGroups, (PFN_vkEnumeratePhysicalDeviceGroups)fn, __ATOMIC_RELEASE);
        __atomic_store_n(tt_vk_funcs[idx].real, fn ? (void *)tt_wrap_vkEnumeratePhysicalDeviceGroups : NULL, __ATOMIC_RELEASE);
        return;
    }
    if (idx == idx_vkEnumeratePhysicalDeviceGroupsKHR) {
        __atomic_store_n(&host_vkEnumeratePhysicalDeviceGroupsKHR, (PFN_vkEnumeratePhysicalDeviceGroupsKHR)fn, __ATOMIC_RELEASE);
        __atomic_store_n(tt_vk_funcs[idx].real, fn ? (void *)tt_wrap_vkEnumeratePhysicalDeviceGroupsKHR : NULL, __ATOMIC_RELEASE);
        return;
    }
    if (idx == idx_vkDestroyPipeline) {
        __atomic_store_n(&host_vkDestroyPipeline, (PFN_vkDestroyPipeline)fn, __ATOMIC_RELEASE);
        __atomic_store_n(tt_vk_funcs[idx].real, fn ? (void *)tt_wrap_vkDestroyPipeline : NULL, __ATOMIC_RELEASE);
        return;
    }
    if (idx == idx_vkDestroyImage) {
        __atomic_store_n(&host_vkDestroyImage, (PFN_vkDestroyImage)fn, __ATOMIC_RELEASE);
        __atomic_store_n(tt_vk_funcs[idx].real, fn ? (void *)tt_wrap_vkDestroyImage : NULL, __ATOMIC_RELEASE);
        return;
    }
    if (idx == idx_vkCmdCopyImageToBuffer) {
        __atomic_store_n(&host_vkCmdCopyImageToBuffer, (PFN_vkCmdCopyImageToBuffer)fn, __ATOMIC_RELEASE);
        __atomic_store_n(tt_vk_funcs[idx].real, fn ? (void *)tt_wrap_vkCmdCopyImageToBuffer : NULL, __ATOMIC_RELEASE);
        return;
    }
    if (idx == idx_vkCmdCopyImageToBuffer2) {
        __atomic_store_n(&host_vkCmdCopyImageToBuffer2, (PFN_vkCmdCopyImageToBuffer2)fn, __ATOMIC_RELEASE);
        __atomic_store_n(tt_vk_funcs[idx].real, fn ? (void *)tt_wrap_vkCmdCopyImageToBuffer2 : NULL, __ATOMIC_RELEASE);
        return;
    }
    if (idx == idx_vkCmdCopyImageToBuffer2KHR) {
        __atomic_store_n(&host_vkCmdCopyImageToBuffer2KHR, (PFN_vkCmdCopyImageToBuffer2KHR)fn, __ATOMIC_RELEASE);
        __atomic_store_n(tt_vk_funcs[idx].real, fn ? (void *)tt_wrap_vkCmdCopyImageToBuffer2KHR : NULL, __ATOMIC_RELEASE);
        return;
    }
    if (idx == idx_vkGetDeviceQueue) {
        __atomic_store_n(&host_vkGetDeviceQueue, (PFN_vkGetDeviceQueue)fn, __ATOMIC_RELEASE);
        __atomic_store_n(tt_vk_funcs[idx].real, fn ? (void *)tt_wrap_vkGetDeviceQueue : NULL, __ATOMIC_RELEASE);
        return;
    }
    if (idx == idx_vkGetDeviceQueue2) {
        __atomic_store_n(&host_vkGetDeviceQueue2, (PFN_vkGetDeviceQueue2)fn, __ATOMIC_RELEASE);
        __atomic_store_n(tt_vk_funcs[idx].real, fn ? (void *)tt_wrap_vkGetDeviceQueue2 : NULL, __ATOMIC_RELEASE);
        return;
    }
    if (idx == idx_vkGetSemaphoreCounterValue) {
        __atomic_store_n(&host_vkGetSemaphoreCounterValue, (PFN_vkGetSemaphoreCounterValue)fn, __ATOMIC_RELEASE);
        __atomic_store_n(tt_vk_funcs[idx].real, fn ? (void *)tt_wrap_vkGetSemaphoreCounterValue : NULL, __ATOMIC_RELEASE);
        return;
    }
    if (idx == idx_vkGetSemaphoreCounterValueKHR) {
        __atomic_store_n(&host_vkGetSemaphoreCounterValueKHR, (PFN_vkGetSemaphoreCounterValueKHR)fn, __ATOMIC_RELEASE);
        __atomic_store_n(tt_vk_funcs[idx].real, fn ? (void *)tt_wrap_vkGetSemaphoreCounterValueKHR : NULL, __ATOMIC_RELEASE);
        return;
    }
    if (idx == idx_vkSignalSemaphore) {
        __atomic_store_n(&host_vkSignalSemaphore, (PFN_vkSignalSemaphore)fn, __ATOMIC_RELEASE);
        __atomic_store_n(tt_vk_funcs[idx].real, fn ? (void *)tt_wrap_vkSignalSemaphore : NULL, __ATOMIC_RELEASE);
        return;
    }
    if (idx == idx_vkSignalSemaphoreKHR) {
        __atomic_store_n(&host_vkSignalSemaphoreKHR, (PFN_vkSignalSemaphoreKHR)fn, __ATOMIC_RELEASE);
        __atomic_store_n(tt_vk_funcs[idx].real, fn ? (void *)tt_wrap_vkSignalSemaphoreKHR : NULL, __ATOMIC_RELEASE);
        return;
    }
    if (idx == idx_vkWaitSemaphores) {
        __atomic_store_n(&host_vkWaitSemaphores, (PFN_vkWaitSemaphores)fn, __ATOMIC_RELEASE);
        __atomic_store_n(tt_vk_funcs[idx].real, fn ? (void *)tt_wrap_vkWaitSemaphores : NULL, __ATOMIC_RELEASE);
        return;
    }
    if (idx == idx_vkWaitSemaphoresKHR) {
        __atomic_store_n(&host_vkWaitSemaphoresKHR, (PFN_vkWaitSemaphoresKHR)fn, __ATOMIC_RELEASE);
        __atomic_store_n(tt_vk_funcs[idx].real, fn ? (void *)tt_wrap_vkWaitSemaphoresKHR : NULL, __ATOMIC_RELEASE);
        return;
    }
#ifndef __x86_64__
    if (idx == idx_vkMapMemory) {
        __atomic_store_n(&host_vkMapMemory, (PFN_vkMapMemory)fn, __ATOMIC_RELEASE);
        __atomic_store_n(tt_vk_funcs[idx].real, fn ? (void *)tt_wrap_vkMapMemory : NULL, __ATOMIC_RELEASE);
        return;
    }
    if (idx == idx_vkMapMemory2) {
        __atomic_store_n(&host_vkMapMemory2, (PFN_vkMapMemory2)fn, __ATOMIC_RELEASE);
        __atomic_store_n(tt_vk_funcs[idx].real, fn ? (void *)tt_wrap_vkMapMemory2 : NULL, __ATOMIC_RELEASE);
        return;
    }
    if (idx == idx_vkMapMemory2KHR) {
        __atomic_store_n(&host_vkMapMemory2KHR, (PFN_vkMapMemory2KHR)fn, __ATOMIC_RELEASE);
        __atomic_store_n(tt_vk_funcs[idx].real, fn ? (void *)tt_wrap_vkMapMemory2KHR : NULL, __ATOMIC_RELEASE);
        return;
    }
    if (idx == idx_vkGetPhysicalDeviceMemoryProperties) {
        __atomic_store_n(&host_vkGetPhysicalDeviceMemoryProperties, (PFN_vkGetPhysicalDeviceMemoryProperties)fn, __ATOMIC_RELEASE);
        __atomic_store_n(tt_vk_funcs[idx].real, fn ? (void *)tt_wrap_vkGetPhysicalDeviceMemoryProperties : NULL, __ATOMIC_RELEASE);
        return;
    }
    if (idx == idx_vkGetPhysicalDeviceMemoryProperties2) {
        __atomic_store_n(&host_vkGetPhysicalDeviceMemoryProperties2, (PFN_vkGetPhysicalDeviceMemoryProperties2)fn, __ATOMIC_RELEASE);
        __atomic_store_n(tt_vk_funcs[idx].real, fn ? (void *)tt_wrap_vkGetPhysicalDeviceMemoryProperties2 : NULL, __ATOMIC_RELEASE);
        return;
    }
    if (idx == idx_vkGetPhysicalDeviceMemoryProperties2KHR) {
        __atomic_store_n(&host_vkGetPhysicalDeviceMemoryProperties2KHR, (PFN_vkGetPhysicalDeviceMemoryProperties2KHR)fn, __ATOMIC_RELEASE);
        __atomic_store_n(tt_vk_funcs[idx].real, fn ? (void *)tt_wrap_vkGetPhysicalDeviceMemoryProperties2KHR : NULL, __ATOMIC_RELEASE);
        return;
    }
#endif
    __atomic_store_n(tt_vk_funcs[idx].real, fn, __ATOMIC_RELEASE);
}

/* caller holds vk_lock */
static void dev_cache_set(int idx, void *key, void *fn)
{
    if (!key || !fn) return;
    dev_disp_cache *c = &dev_cache[idx];
    int slot;
    if (c->key[0] == key) slot = 0;
    else if (c->key[1] == key) slot = 1;
    else if (!c->key[0]) slot = 0;
    else slot = 1;
    uint32_t s = __atomic_load_n(&c->seq, __ATOMIC_RELAXED);
    __atomic_exchange_n(&c->seq, s + 1, __ATOMIC_ACQ_REL);
    __atomic_store_n(&c->key[slot], key, __ATOMIC_RELAXED);
    __atomic_store_n(&c->fn[slot], fn, __ATOMIC_RELAXED);
    __atomic_store_n(&c->seq, s + 2, __ATOMIC_RELEASE);
}
/* caller holds vk_lock */
static void *find_loader_trampoline(const char *name)
{
    auto *v = live_instances();
    for (auto it = v->rbegin(); it != v->rend(); ++it) {
        void *t = (void *)host_gipa(it->inst, name);
        if (t) return t;
    }
    return NULL;
}
/* caller holds vk_lock */
static void dev_downgrade_locked(int idx)
{
    const tt_vk_func *f = &tt_vk_funcs[idx];
    void *tramp = find_loader_trampoline(f->name);
    if (tramp) {
        dev_state[idx] = DEV_MULTI_TRAMP;
        vk_store_real_locked(idx, tramp);
    } else if (void *d = disp_of(idx)) {
        dev_state[idx] = DEV_MULTI_DISP;
        vk_store_real_locked(idx, d);
    } else {
        /* Loader-terminated command with no loader trampoline: keep existing non-NULL pointer */
        dev_state[idx] = DEV_MULTI_TRAMP;
    }
}
/* Hot SPECIAL level-2 commands that are safe to call directly via vkGetDeviceProcAddr in single-ICD
 * processes (not loader-terminated like vkDestroyDevice/vkCreateSwapchainKHR; vkGetDeviceProcAddr
 * still routes through any active implicit device layers before reaching the ICD). */
static bool special_direct_ok(const char *name)
{
    return !strcmp(name, "vkAcquireNextImageKHR") ||
           !strcmp(name, "vkAcquireNextImage2KHR") ||
           !strcmp(name, "vkQueuePresentKHR") ||
           !strcmp(name, "vkWaitForPresentKHR") ||
           !strcmp(name, "vkWaitForPresent2KHR") ||
           !strcmp(name, "vkGetSwapchainStatusKHR") ||
           !strcmp(name, "vkCreateImage") ||
           !strcmp(name, "vkCreateBuffer") ||
           !strcmp(name, "vkAllocateMemory") ||
           !strcmp(name, "vkFreeMemory") ||
           !strcmp(name, "vkCreateSemaphore") ||
           !strcmp(name, "vkDestroySemaphore") ||
           !strcmp(name, "vkCreateFence") ||
           !strcmp(name, "vkDestroyFence") ||
           !strcmp(name, "vkQueueSubmit") ||
           !strcmp(name, "vkQueueSubmit2") ||
           !strcmp(name, "vkQueueSubmit2KHR");
}
static void *tt_vk_dev_dispatch(void *handle, int idx)
{
    void *key = handle ? *(void **)handle : NULL;
    if (key) {
        dev_disp_cache *c = &dev_cache[idx];
        uint32_t s1 = __atomic_load_n(&c->seq, __ATOMIC_ACQUIRE);
        if (__builtin_expect((s1 & 1) == 0, 1)) {
            void *k0 = __atomic_load_n(&c->key[0], __ATOMIC_RELAXED);
            void *f0 = __atomic_load_n(&c->fn[0], __ATOMIC_RELAXED);
            void *k1 = __atomic_load_n(&c->key[1], __ATOMIC_RELAXED);
            void *f1 = __atomic_load_n(&c->fn[1], __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__builtin_expect(__atomic_load_n(&c->seq, __ATOMIC_RELAXED) == s1, 1)) {
                if (k0 == key && f0) return f0;
                if (k1 == key && f1) return f1;
            }
        }
    }
    tt::SysvScopedLock l(vk_lock);
    auto *v = dev_fns();
    void *fallback = NULL;
    for (auto it = v->rbegin(); it != v->rend(); ++it) {
        if (it->idx != idx) continue;
        if (it->key == key) {
            dev_cache_set(idx, key, it->fn);
            return it->fn;
        }
        if (!fallback) fallback = it->fn;
    }
    /* Lazily resolve for this device's own ICD (even if the handle is a VkQueue/VkCommandBuffer
     * and the app never called vkGetDeviceProcAddr for this command on this device). */
    if (key) {
        PFN_vkGetDeviceProcAddr real_gdpa = __atomic_load_n(&tt_real_vkGetDeviceProcAddr, __ATOMIC_ACQUIRE);
        if (real_gdpa) {
            for (const auto &ld : *live_devs()) {
                if (ld.key == key) {
                    void *fn = (void *)real_gdpa(ld.dev, tt_vk_funcs[idx].name);
                    if (fn) {
                        if (tt::try_vec_grow(*v, v->size() + 1u)) v->push_back({ key, idx, fn });
                        dev_cache_set(idx, key, fn);
                        return fn;
                    }
                    break;
                }
            }
        }
    }
    if (fallback) return fallback;
    void *r = __atomic_load_n(tt_vk_funcs[idx].real, __ATOMIC_ACQUIRE);
    return (r && r != disp_of(idx)) ? r : NULL;
}
static bool dev_dispatch_register(VkDevice dev)
{
    if (!dev) return true;
    void *key = *(void **)dev;
    PFN_vkGetDeviceProcAddr real_gdpa = __atomic_load_n(&tt_real_vkGetDeviceProcAddr, __ATOMIC_ACQUIRE);
    /* Probe non-loader-intercepted core Vulkan 1.0 commands (vkDestroyDevice is intercepted by
     * libvulkan.so.1 and returns the identical loader trampoline for every ICD). */
    void *p0 = NULL, *p1 = NULL;
    if (real_gdpa) {
        vk_nosuspend ns;
        p0 = (void *)real_gdpa(dev, "vkCmdDraw");
        p1 = (void *)real_gdpa(dev, "vkDeviceWaitIdle");
    }
    tt::SysvScopedLock l(vk_lock);
    auto *ld = live_devs();
    if (!tt::try_vec_grow(*ld, ld->size() + 1u)) return false;
    ld->push_back({ key, dev });
    live_devices++;
    if (!have_icd_probe) {
        first_icd_probe[0] = p0;
        first_icd_probe[1] = p1;
        have_icd_probe = true;
        return true;
    }
    if (multi_icd_process || (p0 == first_icd_probe[0] && p1 == first_icd_probe[1])) return true;
    /* Second ICD (or per-device specialized entrypoint) detected: downgrade all currently pinned
     * single-ICD pointers before returning dev. */
    multi_icd_process = true;
    for (int i = 0; i < TT_VK_NFUNCS; i++)
        if (dev_state[i] == DEV_DIRECT) dev_downgrade_locked(i);
    return true;
}
static void dev_dispatch_forget(VkDevice dev)
{
    if (!dev) return;
    void *key = *(void **)dev;
    tt::SysvScopedLock l(vk_lock);
    auto *ld = live_devs();
    size_t old_sz = ld->size();
    ld->erase(std::remove_if(ld->begin(), ld->end(), [dev](const live_dev_entry &e) { return e.dev == dev; }), ld->end());
    bool was_live = ld->size() < old_sz;
    auto *qm = queue_devs();
    for (auto it = qm->begin(); it != qm->end(); ) {
        if (it->second == dev) it = qm->erase(it);
        else ++it;
    }
    auto *v = dev_fns();
    v->erase(std::remove_if(v->begin(), v->end(), [key](const dev_fn_entry &e) { return e.key == key; }), v->end());
    for (int i = 0; i < TT_VK_NFUNCS; i++) {
        dev_disp_cache *c = &dev_cache[i];
        if (c->key[0] == key || c->key[1] == key) {
            uint32_t s = __atomic_load_n(&c->seq, __ATOMIC_RELAXED);
            __atomic_exchange_n(&c->seq, s + 1, __ATOMIC_ACQ_REL);
            if (c->key[0] == key) { __atomic_store_n(&c->key[0], (void *)NULL, __ATOMIC_RELAXED); __atomic_store_n(&c->fn[0], (void *)NULL, __ATOMIC_RELAXED); }
            if (c->key[1] == key) { __atomic_store_n(&c->key[1], (void *)NULL, __ATOMIC_RELAXED); __atomic_store_n(&c->fn[1], (void *)NULL, __ATOMIC_RELAXED); }
            __atomic_store_n(&c->seq, s + 2, __ATOMIC_RELEASE);
        }
    }
    if (was_live && live_devices > 0 && --live_devices == 0) {
        first_icd_probe[0] = first_icd_probe[1] = NULL;
        have_icd_probe = false;
        multi_icd_process = false;
        for (int i = 0; i < TT_VK_NFUNCS; i++) {
            if (dev_state[i] == DEV_INIT) continue;
            dev_state[i] = DEV_INIT;
            dev_direct_fn[i] = NULL;
            if (tt_vk_funcs[i].level != 0) {
                void *tramp = find_loader_trampoline(tt_vk_funcs[i].name);
                vk_store_real_locked(i, tramp);
            }
        }
    }
}
/* caller holds vk_lock; called when the last VkInstance has been destroyed (loader may unload ICDs) */
static void dev_dispatch_reset_all_locked(void)
{
    dev_fns()->clear();
    live_devs()->clear();
    queue_devs()->clear();
    phys_dev_insts()->clear();
    for (int i = 0; i < TT_VK_NFUNCS; i++) {
        dev_state[i] = DEV_INIT;
        dev_direct_fn[i] = NULL;
        if (tt_vk_funcs[i].level != 0) vk_store_real_locked(i, NULL);
        dev_disp_cache *c = &dev_cache[i];
        if (c->key[0] || c->key[1]) {
            uint32_t s = __atomic_load_n(&c->seq, __ATOMIC_RELAXED);
            __atomic_exchange_n(&c->seq, s + 1, __ATOMIC_ACQ_REL);
            __atomic_store_n(&c->key[0], (void *)NULL, __ATOMIC_RELAXED);
            __atomic_store_n(&c->fn[0], (void *)NULL, __ATOMIC_RELAXED);
            __atomic_store_n(&c->key[1], (void *)NULL, __ATOMIC_RELAXED);
            __atomic_store_n(&c->fn[1], (void *)NULL, __ATOMIC_RELAXED);
            __atomic_store_n(&c->seq, s + 2, __ATOMIC_RELEASE);
        }
    }
    first_icd_probe[0] = first_icd_probe[1] = NULL;
    have_icd_probe = false;
    multi_icd_process = false;
    live_devices = 0;
}

static WINAPI __attribute__((noinline, cold)) bool vk_load_slow(void)
{
    bool loaded = false;
    pthread_mutex_lock(&vk_lock);
    if (!host_gipa) {
        extern void tt_set_driver_exe_name(void);   /* opengl.cpp */
        tt_set_driver_exe_name();
        init_dispatch_tables_locked();
        libvk = dlopen("libvulkan.so.1", RTLD_NOW | RTLD_LOCAL);
        if (!libvk) libvk = dlopen("libvulkan.so", RTLD_NOW | RTLD_LOCAL);
        if (libvk) {
            PFN_vkGetInstanceProcAddr gipa = (PFN_vkGetInstanceProcAddr)dlsym(libvk, "vkGetInstanceProcAddr");
            if (gipa) {
                for (int i = 0; i < TT_VK_NFUNCS; i++)
                    if (tt_vk_funcs[i].level == 0) __atomic_store_n(tt_vk_funcs[i].real, (void *)gipa(NULL, tt_vk_funcs[i].name), __ATOMIC_RELEASE);
                __atomic_store_n(&tt_real_vkGetInstanceProcAddr, gipa, __ATOMIC_RELEASE);
                __atomic_store_n(&host_gipa, gipa, __ATOMIC_RELEASE);
                loaded = true;
            } else {
                tt_log("vulkan: libvulkan has no vkGetInstanceProcAddr: %s\n", dlerror());
                dlclose(libvk);
                libvk = NULL;
            }
        } else tt_log("vulkan: cannot load host libvulkan.so.1: %s\n", dlerror());
    }
    pthread_mutex_unlock(&vk_lock);
    if (loaded) tt_nostop_refresh();
    return __atomic_load_n(&host_gipa, __ATOMIC_ACQUIRE) != NULL;
}
static inline __attribute__((always_inline)) bool vk_load(void)
{
    return __builtin_expect(__atomic_load_n(&host_gipa, __ATOMIC_ACQUIRE) != NULL, 1) ? true : vk_load_slow();
}

/* the thunk table sorted by name, made once: concurrent first lookups wait for it (bug: an unguarded "ready" flag
 * let a second thread search the array while the first was still sorting it in place) */
static const tt_vk_func *const *sorted_funcs(void)
{
    static const tt_vk_func *sorted[TT_VK_NFUNCS];
    for (int i = 0; i < TT_VK_NFUNCS; i++) sorted[i] = &tt_vk_funcs[i];
    for (int i = 1; i < TT_VK_NFUNCS; i++) { const tt_vk_func *k = sorted[i]; int j = i - 1; while (j >= 0 && strcmp(sorted[j]->name, k->name) > 0) { sorted[j + 1] = sorted[j]; j--; } sorted[j + 1] = k; }
    return sorted;
}
static const tt_vk_func *const *s_sorted_funcs = nullptr;
static WINAPI __attribute__((noinline, cold)) const tt_vk_func *const *sorted_funcs_init_cold(void)
{
    static const tt_vk_func *const *const sorted = sorted_funcs();
    __atomic_store_n(&s_sorted_funcs, sorted, __ATOMIC_RELEASE);
    return sorted;
}
static const tt_vk_func *find_func(const char *name)
{
    int lo = 0, hi = TT_VK_NFUNCS - 1;
    const tt_vk_func *const *sorted = __atomic_load_n(&s_sorted_funcs, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!sorted, 0)) sorted = sorted_funcs_init_cold();
    while (lo <= hi) { int mid = (lo + hi) / 2, c = strcmp(name, sorted[mid]->name); if (!c) return sorted[mid]; if (c < 0) hi = mid - 1; else lo = mid + 1; }
    return NULL;
}

/* Extensions that make no sense for a Windows application. */
static bool hidden_ext(const char *n)
{
    if (!n) return false;
    static const char *const hide[] = {
        "VK_KHR_wayland_surface", "VK_KHR_xlib_surface", "VK_KHR_xcb_surface", "VK_EXT_acquire_xlib_display",
        "VK_EXT_acquire_drm_display", "VK_KHR_external_memory_fd", "VK_KHR_external_semaphore_fd", "VK_KHR_external_fence_fd",
        "VK_EXT_external_memory_dma_buf", "VK_EXT_physical_device_drm", "VK_EXT_queue_family_foreign", "VK_KHR_display",
        "VK_KHR_display_swapchain", "VK_EXT_direct_mode_display", "VK_EXT_display_surface_counter", "VK_EXT_display_control",
        "VK_KHR_get_display_properties2", "VK_EXT_image_drm_format_modifier", "VK_EXT_external_memory_acquire_unmodified",
        /* Wine winevulkan parity: WSI/platform extensions that mismatch Windows or break on Wayland WSI,
         * plus extensions with unwrapped host callbacks or host MAP_FIXED VM desync */
        "VK_GOOGLE_display_timing", "VK_KHR_shared_presentable_image", "VK_KHR_surface_protected_capabilities",
        "VK_EXT_full_screen_exclusive", "VK_AMD_display_native_hdr", "VK_KHR_maintenance7",
        "VK_EXT_device_memory_report", "VK_EXT_map_memory_placed", "VK_LUNARG_direct_driver_loading",
        /* Titania's own surfaces for other processes' windows (vkCreateInstance enables it itself), not a Windows one */
        "VK_EXT_headless_surface", NULL };
    for (int i = 0; hide[i]; i++) if (!strcmp(n, hide[i])) return true;
    return false;
}
static bool hidden_func(const char *n)
{
    static const char *const hide[] = { "Wayland", "Xlib", "Xcb", "MemoryFd", "SemaphoreFd", "FenceFd", "Drm", "Display", "Headless", "GOOGLE",
        "FullScreenExclusive", "SurfacePresentModes2EXT", "LocalDimming", "SharedSwapchains", "SurfaceCapabilities2EXT", "SwapchainCounterEXT",
        "RegisterDeviceEventEXT" };
    for (; *n; n++)   /* one walk through the name: every program start asks for all of them (was 17 strstr each) */
        if (*n >= 'A' && *n <= 'Z') for (const char *h : hide) if (n[0] == h[0] && n[1] == h[1] && !strncmp(n, h, strlen(h))) return true;
    return false;
}

/* ------------------------------------------------------------------ win32 surface */

struct tt_wl_child;
struct tt_wl_child *tt_wl_child_create_wsi(struct tt_wl_window *ww, HWND hwnd, void **display);
void *tt_wl_child_surface(struct tt_wl_child *c);
void  tt_wl_child_presented(struct tt_wl_child *c, struct tt_wl_window *ww);
bool  tt_wl_child_kill_wsi(struct tt_wl_child *c);
void  tt_wl_child_destroy(struct tt_wl_child *c);
void  tt_wl_child_reuse(struct tt_wl_child *c, struct tt_wl_window *ww, void **display);
void  tt_wl_flush(void);

namespace tt_user32 { void frame_insets(const tt_window *w, RECT *ins); }   /* user32.cpp */

static inline tt_window *vk_top_level(tt_window *w)
{
    for (int d = 0; w && !__atomic_load_n(&w->wl, __ATOMIC_ACQUIRE) && w->parent && d < 64; d++)
        w = tt_window_get(w->parent);
    return w;
}

typedef struct { VkStructureType sType; const void *pNext; VkFlags flags; void *hinstance; HWND hwnd; } VkWin32SurfaceCreateInfoKHR_;
#define VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR_ ((VkStructureType)1000009000)

/* wls: the wl_surface of a Wayland surface (the window's content subsurface, a sibling, or a WS_CHILD subsurface) */
struct vk_surface_entry { VkSurfaceKHR surface; HWND hwnd; bool wayland, remote; void *wls; struct tt_wl_window *ww; struct tt_wl_child *child; uint32_t min_w, min_h, max_w, max_h; bool blend; uint8_t d3d; };
static std::vector<vk_surface_entry> surfaces;
static int surfaces_live = 0;
struct surf_vrr_slot { uint32_t seq; VkSurfaceKHR surf; HWND hwnd; };
static surf_vrr_slot surf_vrr_cache[32];
static uint32_t surf_vrr_overflow;
static void surf_vrr_cache_insert_locked(VkSurfaceKHR s, HWND h)
{
    for (auto &sl : surf_vrr_cache) {
        if (sl.surf == VK_NULL_HANDLE) {
            uint32_t sq = __atomic_load_n(&sl.seq, __ATOMIC_RELAXED);
            __atomic_store_n(&sl.seq, sq + 1u, __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_RELEASE);
            sl.surf = s;
            sl.hwnd = h;
            __atomic_store_n(&sl.seq, sq + 2u, __ATOMIC_RELEASE);
            return;
        }
    }
    __atomic_add_fetch(&surf_vrr_overflow, 1u, __ATOMIC_RELEASE);
}
static void surf_vrr_cache_erase_locked(VkSurfaceKHR s)
{
    for (auto &sl : surf_vrr_cache) {
        if (sl.surf == s) {
            uint32_t sq = __atomic_load_n(&sl.seq, __ATOMIC_RELAXED);
            __atomic_store_n(&sl.seq, sq + 1u, __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_RELEASE);
            sl.surf = VK_NULL_HANDLE;
            sl.hwnd = NULL;
            __atomic_store_n(&sl.seq, sq + 2u, __ATOMIC_RELEASE);
            return;
        }
    }
    if (surf_vrr_overflow) __atomic_sub_fetch(&surf_vrr_overflow, 1u, __ATOMIC_RELEASE);
}
/* dcomp.cpp: the surface this thread makes next for h shows what is below its transparent pixels (a DirectComposition
 * tree does, a swapchain on a window never: programs are only offered VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR). DXVK makes the
 * surface inside CreateSwapChainForHwnd, and destroys and makes it again on the same thread when it was lost: the
 * destroy sets this again. NULL: none. */
static __thread HWND blend_next;
void tt_vk_blend_next(HWND h) { blend_next = h; }
/* D9-1 / PIC-6 (RUN30 part KP): bit-block D3D9/D3D11 swapchains (D3D9 DISCARD/FLIP/COPY,
 * DXGI DISCARD/SEQUENTIAL) composite alpha on glass windows, while flip swapchains stay opaque. */
static std::vector<HWND> blt_hwnds;
static int blt_hwnds_live = 0;
extern int tt_window_glass(const tt_window *w);   /* user32_ext.cpp */
extern bool tt_wl_glass_seen(void);               /* wayland_surface.cpp */
extern void tt_dcomp_hook_glass_d3d(void);        /* dcomp.cpp */
static void wsi_refresh_glass_blend(HWND h, bool blt_update, bool blt_val);
void tt_vk_set_blt_hwnd(HWND h, bool blt)
{
    if (!h) return;
    bool changed = false;
    {
        tt::SysvScopedLock l(vk_lock);
        auto it = std::find(blt_hwnds.begin(), blt_hwnds.end(), h);
        if (it != blt_hwnds.end()) {
            if (!blt) {
                *it = blt_hwnds.back();
                blt_hwnds.pop_back();
                __atomic_sub_fetch(&blt_hwnds_live, 1, __ATOMIC_RELEASE);
                changed = true;
            }
        } else if (blt) {
            if (tt::try_vec_grow(blt_hwnds, blt_hwnds.size() + 1u)) {
                blt_hwnds.push_back(h);
                __atomic_add_fetch(&blt_hwnds_live, 1, __ATOMIC_RELEASE);
                changed = true;
            }
        }
    }
    if (changed) wsi_refresh_glass_blend(h, true, blt);
}
static bool hwnd_is_blt(HWND h)
{
    if (!h || __atomic_load_n(&blt_hwnds_live, __ATOMIC_ACQUIRE) == 0) return false;
    tt::SysvScopedLock l(vk_lock);
    for (HWND x : blt_hwnds) if (x == h) return true;
    return false;
}
static bool surface_map(VkSurfaceKHR s, HWND h, void *wls, struct tt_wl_window *ww = NULL, bool remote = false, struct tt_wl_child *child = NULL, uint8_t d3d = 0)
{
    tt::SysvScopedLock l(vk_lock);
    vk_surface_entry ent = { s, h, wls != NULL, remote, wls, ww, child, 0, 0, 0, 0, h && h == blend_next, d3d };
    for (auto &e : surfaces) {
        if (!e.surface) { e = ent; surf_vrr_cache_insert_locked(s, h); __atomic_add_fetch(&surfaces_live, 1, __ATOMIC_RELEASE); return true; }
    }
    if (!tt::try_vec_grow(surfaces, surfaces.size() + 1u)) return false;
    surfaces.push_back(ent);
    surf_vrr_cache_insert_locked(s, h);
    __atomic_add_fetch(&surfaces_live, 1, __ATOMIC_RELEASE);
    return true;
}
static void surface_get_info(VkSurfaceKHR s, void **wls, HWND *hwnd, struct tt_wl_child **child, uint32_t *min_w, uint32_t *min_h, uint32_t *max_w, uint32_t *max_h) { tt::SysvScopedLock l(vk_lock); for (const auto &e : surfaces) if (e.surface == s) { *wls = e.wls; *hwnd = e.hwnd; if (child) *child = e.child; *min_w = e.min_w; *min_h = e.min_h; *max_w = e.max_w; *max_h = e.max_h; break; } }
/* a surface on another process's window (xwindow.cpp): presented through Titania's own swapchains */
static bool surface_is_remote(VkSurfaceKHR s) { tt::SysvScopedLock l(vk_lock); for (const auto &e : surfaces) if (e.surface == s) return e.remote; return false; }
static bool surface_blends(VkSurfaceKHR s) { tt::SysvScopedLock l(vk_lock); for (const auto &e : surfaces) if (e.surface == s) return e.blend; return false; }
static uint8_t surface_d3d(VkSurfaceKHR s) { tt::SysvScopedLock l(vk_lock); for (const auto &e : surfaces) if (e.surface == s) return e.d3d; return 0; }
static bool surface_is_wayland(VkSurfaceKHR s) { tt::SysvScopedLock l(vk_lock); for (const auto &e : surfaces) if (e.surface == s) return e.wayland; return false; }
/* user32 (a window that loses its own Wayland surface, review 107 M4): a Vulkan surface on it or a child uses that surface */
bool tt_vk_window_has_wayland_surface(HWND h)
{
    if (__atomic_load_n(&surfaces_live, __ATOMIC_ACQUIRE) == 0) return false;
    tt_window *w = h ? tt_window_get(h) : NULL;
    tt::SysvScopedLock l(vk_lock);
    for (const auto &e : surfaces)
        if (e.surface && e.wayland &&
            (e.hwnd == h ||
             (w && e.child && vk_top_level(tt_window_get(e.hwnd)) == w)))
            return true;
    return false;
}
static void wsi_window_destroying(HWND hwnd);
/* DestroyWindow on a window with a live Vulkan WSI surface: mark its swapchain(s) destroyed and drain any
 * in-flight FIFO present before tt_wl_destroy unmaps the surface (PRE-4); for WS_CHILD, tear down its
 * subsurface role and keep c->s alive in wsi_dead until vkDestroySurfaceKHR */
void tt_vk_window_destroyed(HWND hwnd)
{
    if (!hwnd) return;
    if (__atomic_load_n(&blt_hwnds_live, __ATOMIC_ACQUIRE) != 0) tt_vk_set_blt_hwnd(hwnd, false);
    if (__atomic_load_n(&surfaces_live, __ATOMIC_ACQUIRE) == 0) return;
    wsi_window_destroying(hwnd);
    bool changed = false;
    {
        tt::SysvScopedLock l(vk_lock);
        for (const auto &e : surfaces)
            if (e.surface && e.hwnd == hwnd && e.child)
                changed |= tt_wl_child_kill_wsi(e.child);
    }
    if (changed) tt_wl_flush();
}
static HWND surface_hwnd(VkSurfaceKHR s) { tt::SysvScopedLock l(vk_lock); for (const auto &e : surfaces) if (e.surface == s) return e.hwnd; return NULL; }
static bool surface_unmap(VkSurfaceKHR s, void **wls_out = NULL, struct tt_wl_window **ww_out = NULL, struct tt_wl_child **child_out = NULL) { tt::SysvScopedLock l(vk_lock); for (auto &e : surfaces) if (e.surface == s) { if (wls_out) *wls_out = e.wls; if (ww_out) *ww_out = e.ww; if (child_out) *child_out = e.child; if (e.blend) blend_next = e.hwnd; e = {}; surf_vrr_cache_erase_locked(s); __atomic_sub_fetch(&surfaces_live, 1, __ATOMIC_RELEASE); return true; } return false; }
extern WINAPI uint32_t tt_hwnd_vrr_active_ms(HWND h);
extern void tt_wl_vrr_rearm_window(struct tt_wl_window *ww);
static VKT_WINAPI __attribute__((noinline, cold)) uint32_t vk_surface_vrr_slow_ms(VkSurfaceKHR s)
{
    HWND h = surface_hwnd(s);
    return h ? tt_hwnd_vrr_active_ms(h) : 0u;
}
/* Lock-free, 0-spill VRR query by VkSurfaceKHR (0 = fixed refresh, 1 = VRR active). */
static VKT_WINAPI __attribute__((no_stack_protector)) uint32_t tt_vk_titania_surface_vrr_active(VkSurfaceKHR s)
{
    if (!s) return 0u;
    bool contend = false;
    for (const auto &sl : surf_vrr_cache) {
        uint32_t sq = __atomic_load_n(&sl.seq, __ATOMIC_ACQUIRE);
        if (__builtin_expect(sq & 1u, 0)) { contend = true; continue; }
        VkSurfaceKHR cs = sl.surf;
        if (cs != s) continue;
        HWND h = sl.hwnd;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__builtin_expect(__atomic_load_n(&sl.seq, __ATOMIC_RELAXED) == sq, 1))
            return h ? tt_hwnd_vrr_active_ms(h) : 0u;
        contend = true;
    }
    if (__builtin_expect(contend || __atomic_load_n(&surf_vrr_overflow, __ATOMIC_ACQUIRE) != 0, 0))
        return vk_surface_vrr_slow_ms(s);
    return 0u;
}
static uint32_t vk_host_surface_vrr_active(VkSurfaceKHR s) { return tt_vk_titania_surface_vrr_active(s); }
static uint32_t vk_host_hwnd_vrr_active(HWND h) { return tt_hwnd_vrr_active_ms(h); }
/* a local surface (Wayland or headless) whose HWND is not (or no longer) a live window, or whose
 * kept wl_surface was orphaned by DestroyWindow: Windows drivers create a surface for a NULL or
 * dead HWND, then report it lost to capability queries and refuse swapchains on it */
static bool surface_is_windowless(VkSurfaceKHR s)
{
    if (!s) return false;
    bool local = false; HWND h = NULL; void *wls = NULL;
    {
        tt::SysvScopedLock l(vk_lock);
        for (const auto &e : surfaces) if (e.surface == s) { local = !e.remote; h = e.hwnd; wls = e.wls; break; }
    }
    return local && (!tt_window_get(h) || (wls && __builtin_expect(tt_wl_vulkan_any_dead(), 0) && tt_wl_vulkan_surface_dead(wls)));
}

static uint8_t instance_d3d(VkInstance inst)
{
    tt::SysvScopedLock l(vk_lock);
    for (const auto &e : *live_instances()) if (e.inst == inst) return e.d3d;
    return 0;
}
static void *host_gipa_live(VkInstance inst, const char *name)
{
    tt::SysvScopedLock l(vk_lock);
    if (!host_gipa) return NULL;
    for (const auto &e : *live_instances())
        if (e.inst == inst) return (void *)host_gipa(inst, name);
    return NULL;
}

static void wsi_top_changed(void);
static void wsi_surface_destroyed(VkSurfaceKHR s);
/* dcomp.cpp replaces its swapchain on h: if h is a child window, the wl_surface of the old one stays and goes to the
 * surface this thread makes next there, so that the window keeps its picture until the new swapchain's first frame (bug:
 * it was gone for up to 100 ms). NULL: done, what nobody took goes. */
static __thread HWND keep_for;
static __thread struct tt_wl_child *kept_child;
void tt_vk_keep_child(HWND h)
{
    keep_for = h;
    if (h || !kept_child) return;
    tt_wl_child_destroy(kept_child);
    kept_child = NULL;
    wsi_top_changed();
}
static __attribute__((noinline, cold)) VkResult surface_table_full(VkInstance inst, VkSurfaceKHR *out)
{
    tt_log("vulkan: OOM growing surface table: vkCreateWin32SurfaceKHR refused\n");
    if (PFN_vkDestroySurfaceKHR fn = __atomic_load_n(&tt_real_vkDestroySurfaceKHR, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; fn(inst, *out, NULL); }
    *out = VK_NULL_HANDLE;
    return VK_ERROR_OUT_OF_HOST_MEMORY;
}
static WINAPI VkResult tt_vkCreateWin32SurfaceKHR(VkInstance inst, const VkWin32SurfaceCreateInfoKHR_ *info, const VkAllocationCallbacks *a, VkSurfaceKHR *out)
{
    (void)a;
    void *hp = NULL;
    if (!info || !out || !tt_peek_ptr(&info->hwnd, &hp))
        return VK_ERROR_INITIALIZATION_FAILED;
    if (!vk_can_write(out, sizeof *out))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    HWND hwnd = (HWND)hp;
    tt_window *w = tt_window_get(hwnd);
    if ((!w && tt_xwin_owner(hwnd, NULL)) || (w && tt_xembed_host(hwnd))) {   /* another process's window, or ours embedded in one: a headless surface, Titania's swapchains */
        VkHeadlessSurfaceCreateInfoEXT ci = { VK_STRUCTURE_TYPE_HEADLESS_SURFACE_CREATE_INFO_EXT, NULL, 0 };
        PFN_vkCreateHeadlessSurfaceEXT f = (PFN_vkCreateHeadlessSurfaceEXT)host_gipa_live(inst, "vkCreateHeadlessSurfaceEXT");
        VkSurfaceKHR surf = VK_NULL_HANDLE;
        VkResult r = VK_ERROR_EXTENSION_NOT_PRESENT;
        if (f) { vk_nosuspend ns; r = f(inst, &ci, NULL, &surf); }
        if (r == VK_SUCCESS && !surface_map(surf, hwnd, NULL, NULL, true)) r = surface_table_full(inst, &surf);
        if (r == VK_SUCCESS && !tt_poke_copy(out, &surf, sizeof surf)) {
            void *uwls = NULL; struct tt_wl_window *uww = NULL; struct tt_wl_child *uchild = NULL;
            surface_unmap(surf, &uwls, &uww, &uchild);
            if (PFN_vkDestroySurfaceKHR dfn = __atomic_load_n(&tt_real_vkDestroySurfaceKHR, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; dfn(inst, surf, NULL); }
            r = VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        TT_TRACE("vkCreateWin32SurfaceKHR(hwnd=%p) -> another process's window, result %d\n", hwnd, r);
        return r;
    }
    tt_window *top = vk_top_level(w);
    struct tt_wl_window *ww = (top && tt_wl_available()) ? __atomic_load_n(&top->wl, __ATOMIC_ACQUIRE) : NULL;
    void *display = NULL;
    bool is_child = w && top && w != top;
    struct tt_wl_child *child = NULL;
    if (ww && is_child) {
        if (kept_child && hwnd == keep_for) { child = kept_child; kept_child = NULL; tt_wl_child_reuse(child, ww, &display); }
        else child = tt_wl_child_create_wsi(ww, hwnd, &display);
    }
    void *wls = is_child ? (child ? tt_wl_child_surface(child) : NULL) : (ww ? tt_wl_vulkan_surface(ww, &display) : NULL);
    VkSurfaceKHR surf = VK_NULL_HANDLE;
    VkResult r = VK_ERROR_EXTENSION_NOT_PRESENT;
    if (wls) {
        VkWaylandSurfaceCreateInfoKHR ci = { VK_STRUCTURE_TYPE_WAYLAND_SURFACE_CREATE_INFO_KHR, NULL, 0, ((wl_display*)display), ((wl_surface*)wls) };
        PFN_vkCreateWaylandSurfaceKHR f = (PFN_vkCreateWaylandSurfaceKHR)host_gipa_live(inst, "vkCreateWaylandSurfaceKHR");
        if (f) { vk_nosuspend ns; r = f(inst, &ci, NULL, &surf); }
    } else {
        VkHeadlessSurfaceCreateInfoEXT ci = { VK_STRUCTURE_TYPE_HEADLESS_SURFACE_CREATE_INFO_EXT, NULL, 0 };
        PFN_vkCreateHeadlessSurfaceEXT f = (PFN_vkCreateHeadlessSurfaceEXT)host_gipa_live(inst, "vkCreateHeadlessSurfaceEXT");
        if (f) { vk_nosuspend ns; r = f(inst, &ci, NULL, &surf); }
    }
    if (r == VK_SUCCESS && !surface_map(surf, hwnd, wls, ww, false, child, instance_d3d(inst))) r = surface_table_full(inst, &surf);
    if (r == VK_SUCCESS && !tt_poke_copy(out, &surf, sizeof surf)) {
        void *uwls = NULL; struct tt_wl_window *uww = NULL; struct tt_wl_child *uchild = NULL;
        surface_unmap(surf, &uwls, &uww, &uchild);
        if (PFN_vkDestroySurfaceKHR dfn = __atomic_load_n(&tt_real_vkDestroySurfaceKHR, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; dfn(inst, surf, NULL); }
        r = VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    if (r != VK_SUCCESS) {
        if (child) tt_wl_child_destroy(child);
        else if (wls) tt_wl_vulkan_surface_release(ww, wls);
    }
    if (r == VK_SUCCESS && wls) wsi_top_changed();   /* a new content surface may be on top */
    TT_TRACE("vkCreateWin32SurfaceKHR(hwnd=%p) -> %s surface, result %d\n", hwnd,
             child ? "wayland child" : (wls ? "wayland" : "headless"), r);
    return r;
}

static WINAPI VkBool32 tt_vkGetPhysicalDeviceWin32PresentationSupportKHR(VkPhysicalDevice pd, uint32_t qf)
{
    if (!tt_wl_available()) return VK_TRUE;
    /* the wl_display is only reachable through a window; any queue that can present to a
     * Wayland surface on this display is fine. Mesa reports graphics queues as capable. */
    extern void *tt_wl_display(void);
    PFN_vkGetPhysicalDeviceWaylandPresentationSupportKHR f = NULL;
    {
        tt::SysvScopedLock l(vk_lock);
        auto *v = live_instances();
        auto *pm = phys_dev_insts();
        bool found_owner = false;
        auto pit = pd ? pm->find(pd) : pm->end();
        if (pit != pm->end()) {
            for (auto &e : *v) {
                if (e.inst == pit->second) {
                    found_owner = true;
                    if (!e.wayland_present_support && host_gipa)
                        e.wayland_present_support = (PFN_vkGetPhysicalDeviceWaylandPresentationSupportKHR)host_gipa(e.inst, "vkGetPhysicalDeviceWaylandPresentationSupportKHR");
                    f = e.wayland_present_support;
                    break;
                }
            }
        }
        if (!f && !found_owner) {
            for (auto it = v->rbegin(); it != v->rend(); ++it) {
                if (it->wayland_present_support) { f = it->wayland_present_support; break; }
            }
        }
    }
    if (!f) return VK_TRUE;
    vk_nosuspend ns;
    return f(pd, qf, ((wl_display*)tt_wl_display()));
}

/* Mesa's Wayland WSI reports every graphics queue as supporting any wl_surface, then fails
 * vkGetPhysicalDeviceSurfaceCapabilitiesKHR with VK_ERROR_SURFACE_LOST_KHR when it cannot
 * actually present to the compositor (a hardware driver on a compositor without linux-dmabuf,
 * such as Weston's pixman renderer). A Windows driver answers this query truthfully, and apps
 * choose their GPU with it, so fold in the display-level presentation check. */
static VKT_WINAPI VkResult tt_vk_special_vkGetPhysicalDeviceSurfaceSupportKHR(VkPhysicalDevice pd, uint32_t qf, VkSurfaceKHR s, VkBool32 *sup)
{
    if (!sup || !vk_can_write(sup, sizeof *sup)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    PFN_vkGetPhysicalDeviceSurfaceSupportKHR fn = __atomic_load_n(&tt_real_vkGetPhysicalDeviceSurfaceSupportKHR, __ATOMIC_ACQUIRE);
    if (!fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
    VkBool32 local_sup = VK_FALSE;
    VkResult r;
    { vk_nosuspend ns; r = fn(pd, qf, s, &local_sup); }
    if (r == VK_SUCCESS && local_sup && surface_is_wayland(s)) local_sup = tt_vkGetPhysicalDeviceWin32PresentationSupportKHR(pd, qf);
    if (r == VK_SUCCESS && !tt_poke_copy(sup, &local_sup, sizeof local_sup)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    return r;
}

static __attribute__((noinline)) void wsi_log_caps(const char *what, VkSurfaceKHR s, const VkSurfaceCapabilitiesKHR *c, const void *pnext)
{
    static unsigned n;
    if (__atomic_load_n(&n, __ATOMIC_RELAXED) >= 8) return;
    unsigned k = __atomic_add_fetch(&n, 1, __ATOMIC_RELAXED);
    if (k > 8) return;
    char pn[160] = "none";
    size_t pos = 0;
    int cnt = 0;
    for (const VkBaseInStructure *x = (const VkBaseInStructure *)pnext; x && cnt < 12; x = x->pNext, cnt++) {
        int w = snprintf(pn + pos, sizeof pn - pos, "%s%d", cnt ? "," : "", (int)x->sType);
        if (w <= 0 || (size_t)w >= sizeof pn - pos) break;
        pos += (size_t)w;
    }
    tt_log("vulkan: %s(surface %#llx): images=%u..%u extent=%ux%u min=%ux%u max=%ux%u usage=%#x alpha=%#x transform=%#x pNext=[%s]%s\n",
           what, (unsigned long long)s, c->minImageCount, c->maxImageCount,
           c->currentExtent.width, c->currentExtent.height,
           c->minImageExtent.width, c->minImageExtent.height,
           c->maxImageExtent.width, c->maxImageExtent.height,
           (unsigned)c->supportedUsageFlags, (unsigned)c->supportedCompositeAlpha, (unsigned)c->currentTransform, pn,
           k == 8 ? " (no more logged)" : "");
}
static bool wsi_unseen_extent(VkPhysicalDevice pd, VkSurfaceKHR s, tt_window *w, uint32_t *cw, uint32_t *ch);
static void fix_extent(VkPhysicalDevice pd, VkSurfaceKHR s, VkSurfaceCapabilitiesKHR *c)
{
    /* Windows ICDs never return maxImageCount == 0 (Mesa Wayland WSI's "unlimited"); apps and FSR3
     * comparing against maxImageCount without a > 0 guard fail every frame and recreate (Wine win32u) */
    if (!c->maxImageCount) c->maxImageCount = c->minImageCount > 16 ? c->minImageCount : 16;
    /* Win32 WSI advertises only VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR (Wayland adds PRE_MULTIPLIED) */
    if (c->supportedCompositeAlpha & VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR)
        c->supportedCompositeAlpha = VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR;
    /* Win32 WSI does not advertise VK_IMAGE_USAGE_ATTACHMENT_FEEDBACK_LOOP_BIT_EXT (0x80000, added by Mesa lavapipe) */
    c->supportedUsageFlags &= ~0x00080000u;
    if (c->currentExtent.width != 0xFFFFFFFFu) return;
    uint32_t min_w = c->minImageExtent.width, min_h = c->minImageExtent.height;
    uint32_t max_w = c->maxImageExtent.width, max_h = c->maxImageExtent.height;
    HWND hwnd = NULL;
    {
        tt::SysvScopedLock l(vk_lock);
        for (auto &e : surfaces) if (e.surface == s) {
            hwnd = e.hwnd;
            if (min_w && min_w != 0xFFFFFFFFu) e.min_w = min_w;
            if (min_h && min_h != 0xFFFFFFFFu) e.min_h = min_h;
            if (max_w && max_w != 0xFFFFFFFFu) e.max_w = max_w;
            if (max_h && max_h != 0xFFFFFFFFu) e.max_h = max_h;
            break;
        }
    }
    tt_window *w = tt_window_get(hwnd);
    uint32_t cw = 1, ch = 1;
    bool zero = false;
    tt_xwin_info xi;
    if (w) {
        tt_window *top = vk_top_level(w);
        if (w->minimized || (top && top->minimized)) {
            uint8_t d3d = surface_d3d(s);
            zero = (!w->minimized && d3d < 2) || !wsi_unseen_extent(pd, s, w, &cw, &ch);
            if (zero) cw = ch = 0;
        } else {
            int rw = w->client.right - w->client.left, rh = w->client.bottom - w->client.top;
            cw = rw > 0 ? (uint32_t)rw : 0; ch = rh > 0 ? (uint32_t)rh : 0;
            if (cw == 0 || ch == 0) {
                zero = surface_d3d(s) < 2 || !wsi_unseen_extent(pd, s, w, &cw, &ch);
                if (zero) cw = ch = 0;
            }
        }
    } else if (tt_xwin_query(hwnd, &xi)) {
        if (xi.iconic) {
            cw = ch = 0;
            zero = true;
        } else {
            int rw = xi.client.right - xi.client.left, rh = xi.client.bottom - xi.client.top;
            cw = rw > 0 ? (uint32_t)rw : 0; ch = rh > 0 ? (uint32_t)rh : 0;
            if (cw == 0 || ch == 0) zero = true;
        }
    }
    if (!zero) {
        if (cw < c->minImageExtent.width) cw = c->minImageExtent.width;
        if (ch < c->minImageExtent.height) ch = c->minImageExtent.height;
    }
    if (cw > c->maxImageExtent.width) cw = c->maxImageExtent.width;
    if (ch > c->maxImageExtent.height) ch = c->maxImageExtent.height;
    c->currentExtent.width = cw; c->currentExtent.height = ch;
    /* Windows drivers report the window size as the only valid extent */
    c->minImageExtent = c->maxImageExtent = c->currentExtent;
}
static VKT_WINAPI VkResult tt_vk_special_vkGetPhysicalDeviceSurfaceCapabilitiesKHR(VkPhysicalDevice pd, VkSurfaceKHR s, VkSurfaceCapabilitiesKHR *c)
{
    if (surface_is_windowless(s)) return VK_ERROR_SURFACE_LOST_KHR;
    if (!c) return VK_ERROR_OUT_OF_HOST_MEMORY;
    VkSurfaceCapabilitiesKHR local_c = {};
    VkResult r;
    { vk_nosuspend ns; r = __atomic_load_n(&tt_real_vkGetPhysicalDeviceSurfaceCapabilitiesKHR, __ATOMIC_ACQUIRE)(pd, s, &local_c); }
    if (r == VK_SUCCESS) {
        fix_extent(pd, s, &local_c);
        if (!tt_poke_copy(c, &local_c, sizeof local_c)) return VK_ERROR_OUT_OF_HOST_MEMORY;
        if (__builtin_expect(tt_debug, 0)) wsi_log_caps("vkGetPhysicalDeviceSurfaceCapabilitiesKHR", s, &local_c, NULL);
    }
    return r;
}
static __attribute__((noinline)) bool vk_pnext_readable(const void *head)
{
    const VkBaseInStructure *slow = (const VkBaseInStructure *)head;
    const VkBaseInStructure *fast = slow;
    bool advance_slow = false;
    while (fast) {
        VkBaseInStructure hdr = {};
        if (!vk_read_val(fast, &hdr)) return false;
        size_t sz = ext_pnext_node_size(hdr.sType);
        if (sz > sizeof hdr && !vk_can_read(fast, sz)) return false;
        fast = hdr.pNext;
        if (advance_slow && slow) {
            VkBaseInStructure shdr = {};
            if (!vk_read_val(slow, &shdr)) return false;
            slow = shdr.pNext;
            if (fast && fast == slow) return false; /* cycle */
        }
        advance_slow = !advance_slow;
    }
    return true;
}
static VKT_WINAPI TT_NOSP __attribute__((noinline)) bool vk_pnext_writable(void *head)
{
    VkBaseOutStructure *slow = (VkBaseOutStructure *)head;
    VkBaseOutStructure *fast = slow;
    bool advance_slow = false;
    while (fast) {
        if (!vk_can_write(fast, sizeof(VkBaseOutStructure))) return false;
        VkBaseOutStructure hdr = {};
        if (!vk_read_val(fast, &hdr)) return false;
        size_t sz = ext_pnext_node_size(hdr.sType);
        if (sz > sizeof hdr && !vk_can_write(fast, sz)) return false;
        if (hdr.sType == VK_STRUCTURE_TYPE_SURFACE_PRESENT_SCALING_CAPABILITIES_KHR &&
            !vk_can_write(fast, sizeof(VkSurfacePresentScalingCapabilitiesKHR))) return false;
        if (hdr.sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ID_PROPERTIES &&
            !vk_can_write(fast, sizeof(VkPhysicalDeviceIDProperties))) return false;
        if (hdr.sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_1_PROPERTIES &&
            !vk_can_write(fast, sizeof(VkPhysicalDeviceVulkan11Properties))) return false;
        if (hdr.sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_PROPERTIES &&
            !vk_can_write(fast, sizeof(VkPhysicalDeviceVulkan12Properties))) return false;
        if (hdr.sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TIMELINE_SEMAPHORE_PROPERTIES &&
            !vk_can_write(fast, sizeof(VkPhysicalDeviceTimelineSemaphoreProperties))) return false;
        if (hdr.sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PCI_BUS_INFO_PROPERTIES_EXT &&
            !vk_can_write(fast, sizeof(VkPhysicalDevicePCIBusInfoPropertiesEXT))) return false;
        fast = hdr.pNext;
        if (advance_slow && slow) {
            VkBaseOutStructure shdr = {};
            if (!vk_read_val(slow, &shdr)) return false;
            slow = shdr.pNext;
            if (fast && fast == slow) return false; /* cycle */
        }
        advance_slow = !advance_slow;
    }
    return true;
}
static VKT_WINAPI VkResult tt_vk_special_vkGetPhysicalDeviceSurfaceCapabilities2KHR(VkPhysicalDevice pd, const VkPhysicalDeviceSurfaceInfo2KHR *info, VkSurfaceCapabilities2KHR *c)
{
    VkPhysicalDeviceSurfaceInfo2KHR info_copy = {};
    VkSurfaceCapabilities2KHR c_in = {};
    if (!info || !c || !vk_read_val(info, &info_copy) || !vk_pnext_readable(info_copy.pNext))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (!vk_can_write(c, sizeof *c) || !tt_peek_copy(&c_in, c, sizeof c_in) || !vk_pnext_writable(c_in.pNext))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (surface_is_windowless(info_copy.surface)) return VK_ERROR_SURFACE_LOST_KHR;
    VkResult r;
    { vk_nosuspend ns; r = __atomic_load_n(&tt_real_vkGetPhysicalDeviceSurfaceCapabilities2KHR, __ATOMIC_ACQUIRE)(pd, info, c); }
    if (r == VK_SUCCESS) {
        VkSurfaceCapabilities2KHR c_local = {};
        if (!tt_peek_copy(&c_local, c, sizeof c_local)) return VK_ERROR_OUT_OF_HOST_MEMORY;
        fix_extent(pd, info_copy.surface, &c_local.surfaceCapabilities);
        if (!tt_poke_copy(&c->surfaceCapabilities, &c_local.surfaceCapabilities, sizeof c_local.surfaceCapabilities))
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        VkBaseOutStructure *x = (VkBaseOutStructure *)c_local.pNext;
        VkBaseOutStructure *slow = x;
        bool adv = false;
        while (x) {
            VkBaseOutStructure hdr = {};
            if (!tt_peek_copy(&hdr, x, sizeof hdr)) return VK_ERROR_OUT_OF_HOST_MEMORY;
            if (hdr.sType == VK_STRUCTURE_TYPE_SURFACE_PRESENT_SCALING_CAPABILITIES_KHR) {
                VkSurfacePresentScalingCapabilitiesKHR sc = {};
                if (!tt_peek_copy(&sc, x, sizeof sc)) return VK_ERROR_OUT_OF_HOST_MEMORY;
                bool mod = false;
                if (sc.minScaledImageExtent.width == 0xFFFFFFFFu || sc.minScaledImageExtent.height == 0xFFFFFFFFu) {
                    sc.minScaledImageExtent = c_local.surfaceCapabilities.minImageExtent;
                    mod = true;
                }
                if (sc.maxScaledImageExtent.width == 0xFFFFFFFFu || sc.maxScaledImageExtent.height == 0xFFFFFFFFu) {
                    sc.maxScaledImageExtent = c_local.surfaceCapabilities.maxImageExtent;
                    mod = true;
                }
                if (mod && !tt_poke_copy(x, &sc, sizeof sc)) return VK_ERROR_OUT_OF_HOST_MEMORY;
            }
            x = hdr.pNext;
            if (adv && slow) {
                VkBaseOutStructure shdr = {};
                if (!tt_peek_copy(&shdr, slow, sizeof shdr)) break;
                slow = shdr.pNext;
                if (x && x == slow) break;
            }
            adv = !adv;
        }
        if (__builtin_expect(tt_debug, 0)) wsi_log_caps("vkGetPhysicalDeviceSurfaceCapabilities2KHR", info_copy.surface, &c_local.surfaceCapabilities, c_local.pNext);
    }
    return r;
}
/* Windows drivers report B8G8R8A8_UNORM + SRGB_NONLINEAR at [0] and B8G8R8A8_SRGB + SRGB_NONLINEAR
 * at [1]; Wayland/headless drivers often order R8G8B8A8 or _SRGB first (Wine win32u / Win11 parity). */
static bool is_win_surface_format(const VkSurfaceFormatKHR &f, VkFormat fmt)
{
    return f.format == fmt && f.colorSpace == VK_COLOR_SPACE_SRGB_NONLINEAR_KHR;
}
static void sort_surface_formats(VkSurfaceFormatKHR *fmts, uint32_t count)
{
    static const VkFormat pref[2] = { VK_FORMAT_B8G8R8A8_UNORM, VK_FORMAT_B8G8R8A8_SRGB };
    uint32_t dst = 0;
    for (uint32_t p = 0; p < 2 && dst < count; p++) {
        for (uint32_t i = dst; i < count; i++) {
            if (is_win_surface_format(fmts[i], pref[p])) {
                if (i != dst) {
                    VkSurfaceFormatKHR f = fmts[i];
                    memmove(fmts + dst + 1, fmts + dst, (i - dst) * sizeof *fmts);
                    fmts[dst] = f;
                }
                dst++;
                break;
            }
        }
    }
}
static void sort_surface_formats2(VkSurfaceFormat2KHR *fmts, uint32_t count)
{
    /* extension structs are filled per entry: preserve host order if any are chained */
    for (uint32_t i = 0; i < count; i++) if (fmts[i].pNext) return;
    static const VkFormat pref[2] = { VK_FORMAT_B8G8R8A8_UNORM, VK_FORMAT_B8G8R8A8_SRGB };
    uint32_t dst = 0;
    for (uint32_t p = 0; p < 2 && dst < count; p++) {
        for (uint32_t i = dst; i < count; i++) {
            if (is_win_surface_format(fmts[i].surfaceFormat, pref[p])) {
                if (i != dst) {
                    VkSurfaceFormat2KHR f = fmts[i];
                    memmove(fmts + dst + 1, fmts + dst, (i - dst) * sizeof *fmts);
                    fmts[dst] = f;
                }
                dst++;
                break;
            }
        }
    }
}
/* Mesa Wayland/headless WSI returns {0,0,0xFFFFFFFF,0xFFFFFFFF} for present rectangles;
 * Windows WSI returns the surface HWND's client rect (or 0x0 if NULL/destroyed). */
static VKT_WINAPI VkResult tt_vk_special_vkGetPhysicalDevicePresentRectanglesKHR(VkPhysicalDevice pd, VkSurfaceKHR s, uint32_t *n, VkRect2D *rects)
{
    PFN_vkGetPhysicalDevicePresentRectanglesKHR real_fn = __atomic_load_n(&tt_real_vkGetPhysicalDevicePresentRectanglesKHR, __ATOMIC_ACQUIRE);
    if (!real_fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
    if (!n || !vk_can_write(n, sizeof *n)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    uint32_t cap = 0;
    if (!tt_peek_copy(&cap, n, sizeof cap)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    size_t rbytes = 0;
    if (rects && cap && (!tt::checked_mul((size_t)cap, sizeof(VkRect2D), &rbytes) || !vk_can_write(rects, rbytes)))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    uint32_t local_n = cap;
    tt::guest_array<VkRect2D, 16> local_rects(rects ? cap : 0);
    if (rects && cap && !local_rects.p) return VK_ERROR_OUT_OF_HOST_MEMORY;
    VkResult r;
    { vk_nosuspend ns; r = real_fn(pd, s, &local_n, rects ? local_rects.p : NULL); }
    if (r == VK_SUCCESS || r == VK_INCOMPLETE) {
        if (rects && local_n > 0) {
            if (local_n > cap) local_n = cap;
            HWND hwnd = surface_hwnd(s);
            uint32_t cw = 0, ch = 0;
            tt_window *w = tt_window_get(hwnd);
            tt_xwin_info xi;
            if (w) {
                int rw = w->client.right - w->client.left, rh = w->client.bottom - w->client.top;
                if (rw > 0) cw = (uint32_t)rw;
                if (rh > 0) ch = (uint32_t)rh;
            } else if (hwnd && tt_xwin_query(hwnd, &xi)) {
                int rw = xi.client.right - xi.client.left, rh = xi.client.bottom - xi.client.top;
                if (rw > 0) cw = (uint32_t)rw;
                if (rh > 0) ch = (uint32_t)rh;
            }
            for (uint32_t i = 0; i < local_n; i++) {
                if (local_rects.p[i].extent.width == 0xFFFFFFFFu || local_rects.p[i].extent.height == 0xFFFFFFFFu) {
                    local_rects.p[i].offset.x = 0;
                    local_rects.p[i].offset.y = 0;
                    local_rects.p[i].extent.width = cw;
                    local_rects.p[i].extent.height = ch;
                }
            }
            if (!tt_poke_copy(rects, local_rects.p, (size_t)local_n * sizeof(VkRect2D)))
                return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        if (!tt_poke_copy(n, &local_n, sizeof local_n))
            return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    return r;
}
static VKT_WINAPI VkResult tt_vk_special_vkGetPhysicalDeviceSurfaceFormatsKHR(VkPhysicalDevice pd, VkSurfaceKHR s, uint32_t *n, VkSurfaceFormatKHR *fmts)
{
    PFN_vkGetPhysicalDeviceSurfaceFormatsKHR real_fn = __atomic_load_n(&tt_real_vkGetPhysicalDeviceSurfaceFormatsKHR, __ATOMIC_ACQUIRE);
    if (!n || !vk_can_write(n, sizeof *n)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    uint32_t cap = 0;
    if (!tt_peek_copy(&cap, n, sizeof cap)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    size_t fbytes = 0;
    if (fmts && cap && (!tt::checked_mul((size_t)cap, sizeof(VkSurfaceFormatKHR), &fbytes) || !vk_can_write(fmts, fbytes)))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    uint32_t local_n = cap;
    tt::guest_array<VkSurfaceFormatKHR, 32> local_fmts(fmts ? cap : 0);
    if (fmts && cap && !local_fmts.p) return VK_ERROR_OUT_OF_HOST_MEMORY;
    VkResult r;
    { vk_nosuspend ns; r = real_fn(pd, s, &local_n, fmts ? local_fmts.p : NULL); }
    if (r == VK_SUCCESS && fmts) {
        if (local_n > cap) local_n = cap;
        sort_surface_formats(local_fmts.p, local_n);
        if (local_n && !tt_poke_copy(fmts, local_fmts.p, (size_t)local_n * sizeof(VkSurfaceFormatKHR)))
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        if (!tt_poke_copy(n, &local_n, sizeof local_n)) return VK_ERROR_OUT_OF_HOST_MEMORY;
        return r;
    }
    /* On truncated queries (e.g. *n == 1), fetch & sort the full host list so B8G8R8A8_UNORM still lands at index 0 */
    if (r == VK_INCOMPLETE && fmts && cap > 0) {
        uint32_t total = 0;
        VkResult rc0;
        { vk_nosuspend ns; rc0 = real_fn(pd, s, &total, NULL); }
        if (rc0 == VK_SUCCESS && total > 0) {
            std::unique_ptr<VkSurfaceFormatKHR[]> all(new (std::nothrow) VkSurfaceFormatKHR[total]);
            if (all) {
                uint32_t got_n = total;
                VkResult r2;
                { vk_nosuspend ns; r2 = real_fn(pd, s, &got_n, all.get()); }
                if (r2 == VK_SUCCESS || r2 == VK_INCOMPLETE) {
                    uint32_t got = got_n < total ? got_n : total;
                    sort_surface_formats(all.get(), got);
                    uint32_t copy = cap < got ? cap : got;
                    if (copy && !tt_poke_copy(fmts, all.get(), (size_t)copy * sizeof(VkSurfaceFormatKHR)))
                        return VK_ERROR_OUT_OF_HOST_MEMORY;
                    if (!tt_poke_copy(n, &copy, sizeof copy)) return VK_ERROR_OUT_OF_HOST_MEMORY;
                    return (r2 == VK_INCOMPLETE || copy < got) ? VK_INCOMPLETE : VK_SUCCESS;
                }
            }
        }
        if (local_n > cap) local_n = cap;
        sort_surface_formats(local_fmts.p, local_n);
        if (local_n && !tt_poke_copy(fmts, local_fmts.p, (size_t)local_n * sizeof(VkSurfaceFormatKHR)))
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        if (!tt_poke_copy(n, &local_n, sizeof local_n)) return VK_ERROR_OUT_OF_HOST_MEMORY;
        return r;
    }
    if ((r == VK_SUCCESS || r == VK_INCOMPLETE) && !tt_poke_copy(n, &local_n, sizeof local_n))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    return r;
}
static VKT_WINAPI VkResult tt_vk_special_vkGetPhysicalDeviceSurfaceFormats2KHR(VkPhysicalDevice pd, const VkPhysicalDeviceSurfaceInfo2KHR *info, uint32_t *n, VkSurfaceFormat2KHR *fmts)
{
    PFN_vkGetPhysicalDeviceSurfaceFormats2KHR real_fn = __atomic_load_n(&tt_real_vkGetPhysicalDeviceSurfaceFormats2KHR, __ATOMIC_ACQUIRE);
    VkPhysicalDeviceSurfaceInfo2KHR info_copy = {};
    if (!info || !vk_read_val(info, &info_copy) || !vk_pnext_readable(info_copy.pNext))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (!n || !vk_can_write(n, sizeof *n)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    uint32_t cap = 0;
    if (!tt_peek_copy(&cap, n, sizeof cap)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    size_t fbytes = 0;
    if (fmts && cap && (!tt::checked_mul((size_t)cap, sizeof(VkSurfaceFormat2KHR), &fbytes) || !vk_can_write(fmts, fbytes)))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    tt::guest_array<VkSurfaceFormat2KHR, 32> local_fmts(fmts ? cap : 0);
    if (fmts && cap) {
        if (!local_fmts.p || !local_fmts.read(fmts, cap)) return VK_ERROR_OUT_OF_HOST_MEMORY;
        for (uint32_t i = 0; i < cap; i++)
            if (local_fmts.p[i].pNext && !vk_pnext_writable(local_fmts.p[i].pNext))
                return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    uint32_t local_n = cap;
    VkResult r;
    { vk_nosuspend ns; r = real_fn(pd, info, &local_n, fmts ? local_fmts.p : NULL); }
    if (r == VK_SUCCESS && fmts) {
        if (local_n > cap) local_n = cap;
        sort_surface_formats2(local_fmts.p, local_n);
        if (local_n && !tt_poke_copy(fmts, local_fmts.p, (size_t)local_n * sizeof(VkSurfaceFormat2KHR)))
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        if (!tt_poke_copy(n, &local_n, sizeof local_n)) return VK_ERROR_OUT_OF_HOST_MEMORY;
        return r;
    }
    if (r == VK_INCOMPLETE && fmts && cap > 0) {
        bool any_pnext = false;
        for (uint32_t i = 0; i < cap; i++) if (local_fmts.p[i].pNext) { any_pnext = true; break; }
        if (!any_pnext) {
            uint32_t total = 0;
            VkResult rc0;
            { vk_nosuspend ns; rc0 = real_fn(pd, info, &total, NULL); }
            if (rc0 == VK_SUCCESS && total > 0) {
                std::unique_ptr<VkSurfaceFormat2KHR[]> all(new (std::nothrow) VkSurfaceFormat2KHR[total]);
                if (all) {
                    for (uint32_t i = 0; i < total; i++) { all[i] = {}; all[i].sType = VK_STRUCTURE_TYPE_SURFACE_FORMAT_2_KHR; }
                    uint32_t got_n = total;
                    VkResult r2;
                    { vk_nosuspend ns; r2 = real_fn(pd, info, &got_n, all.get()); }
                    if (r2 == VK_SUCCESS || r2 == VK_INCOMPLETE) {
                        uint32_t got = got_n < total ? got_n : total;
                        sort_surface_formats2(all.get(), got);
                        uint32_t copy = cap < got ? cap : got;
                        if (copy && !tt_poke_copy(fmts, all.get(), (size_t)copy * sizeof(VkSurfaceFormat2KHR)))
                            return VK_ERROR_OUT_OF_HOST_MEMORY;
                        if (!tt_poke_copy(n, &copy, sizeof copy)) return VK_ERROR_OUT_OF_HOST_MEMORY;
                        return (r2 == VK_INCOMPLETE || copy < got) ? VK_INCOMPLETE : VK_SUCCESS;
                    }
                }
            }
        }
        if (local_n > cap) local_n = cap;
        sort_surface_formats2(local_fmts.p, local_n);
        if (local_n && !tt_poke_copy(fmts, local_fmts.p, (size_t)local_n * sizeof(VkSurfaceFormat2KHR)))
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        if (!tt_poke_copy(n, &local_n, sizeof local_n)) return VK_ERROR_OUT_OF_HOST_MEMORY;
        return r;
    }
    if ((r == VK_SUCCESS || r == VK_INCOMPLETE) && !tt_poke_copy(n, &local_n, sizeof local_n))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    return r;
}
/* Windows drivers report a valid adapter LUID matching DXGI/D3DKMT/DXCore (display.cpp: 0x54540001 for
 * adapter 0, 0x54540002 for adapter 1, ...); Linux ICDs leave deviceLUIDValid == VK_FALSE. Match by PCI
 * BDF first (disambiguates identical multi-GPUs), then unique (vendorID, deviceID), and only fall back
 * to adapter 0 when no PCI GPUs exist (leaving software ICDs like lavapipe without a colliding LUID). */
static void fix_device_luid(VkPhysicalDevice pd, VkPhysicalDeviceProperties2 *p, PFN_vkGetPhysicalDeviceProperties2 real_fn)
{
    VkPhysicalDeviceProperties2 p_local = {};
    if (!p || !tt_peek_copy(&p_local, p, sizeof p_local)) return;
    VkPhysicalDeviceIDProperties *id = NULL;
    VkPhysicalDeviceVulkan11Properties *v11 = NULL;
    VkPhysicalDevicePCIBusInfoPropertiesEXT pci_snap = {};
    bool have_pci_in = false;
    VkBaseOutStructure *x = (VkBaseOutStructure *)p_local.pNext;
    VkBaseOutStructure *slow = x;
    bool adv = false;
    while (x) {
        VkBaseOutStructure hdr = {};
        if (!tt_peek_copy(&hdr, x, sizeof hdr)) return;
        if (hdr.sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ID_PROPERTIES) id = (VkPhysicalDeviceIDProperties *)x;
        else if (hdr.sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_1_PROPERTIES) v11 = (VkPhysicalDeviceVulkan11Properties *)x;
        else if (hdr.sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PCI_BUS_INFO_PROPERTIES_EXT) {
            if (tt_peek_copy(&pci_snap, x, sizeof pci_snap)) have_pci_in = true;
        } else if (hdr.sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TIMELINE_SEMAPHORE_PROPERTIES) {
            auto *tl = (VkPhysicalDeviceTimelineSemaphoreProperties *)x;
            uint64_t diff = 0;
            if (tt_peek_copy(&diff, &tl->maxTimelineSemaphoreValueDifference, sizeof diff) && diff > 0xffffffffull) {
                diff = 0xffffffffull;
                (void)tt_poke_copy(&tl->maxTimelineSemaphoreValueDifference, &diff, sizeof diff);
            }
        } else if (hdr.sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_PROPERTIES) {
            auto *v12 = (VkPhysicalDeviceVulkan12Properties *)x;
            uint64_t diff = 0;
            if (tt_peek_copy(&diff, &v12->maxTimelineSemaphoreValueDifference, sizeof diff) && diff > 0xffffffffull) {
                diff = 0xffffffffull;
                (void)tt_poke_copy(&v12->maxTimelineSemaphoreValueDifference, &diff, sizeof diff);
            }
        }
        x = hdr.pNext;
        if (adv && slow) {
            VkBaseOutStructure shdr = {};
            if (!tt_peek_copy(&shdr, slow, sizeof shdr)) break;
            slow = shdr.pNext;
            if (x && x == slow) break;
        }
        adv = !adv;
    }
    if (!id && !v11) return;
    std::vector<tt_display_adapter> adapters;
    tt_display_adapters(adapters);
    bool have_pci = false;
    int ven_dev_matches = 0;
    const tt_display_adapter *first_vd = NULL;
    for (const auto &a : adapters) {
        if (!a.pci) continue;
        have_pci = true;
        if (a.ven == p_local.properties.vendorID && a.dev == p_local.properties.deviceID) {
            if (!first_vd) first_vd = &a;
            ven_dev_matches++;
        }
    }
    VkPhysicalDevicePCIBusInfoPropertiesEXT pci_q = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PCI_BUS_INFO_PROPERTIES_EXT };
    const VkPhysicalDevicePCIBusInfoPropertiesEXT *pci = have_pci_in ? &pci_snap : NULL;
    if (!pci && ven_dev_matches > 1 && pd && real_fn) {
        PFN_vkEnumerateDeviceExtensionProperties edep = __atomic_load_n(&tt_real_vkEnumerateDeviceExtensionProperties, __ATOMIC_ACQUIRE);
        uint32_t ne = 0;
        VkResult erc = VK_ERROR_INITIALIZATION_FAILED;
        if (edep) { vk_nosuspend ns; erc = edep(pd, NULL, &ne, NULL); }
        if (erc == VK_SUCCESS && ne > 0) {
            std::unique_ptr<VkExtensionProperties[]> exts(new (std::nothrow) VkExtensionProperties[ne]);
            VkResult erc2 = VK_ERROR_OUT_OF_HOST_MEMORY;
            if (exts) { vk_nosuspend ns; erc2 = edep(pd, NULL, &ne, exts.get()); }
            if (exts && erc2 == VK_SUCCESS) {
                for (uint32_t i = 0; i < ne; i++) {
                    if (!strcmp(exts[i].extensionName, VK_EXT_PCI_BUS_INFO_EXTENSION_NAME)) {
                        VkPhysicalDeviceProperties2 q2 = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2, &pci_q };
                        { vk_nosuspend ns; real_fn(pd, &q2); }
                        pci = &pci_q;
                        break;
                    }
                }
            }
        }
    }
    const tt_display_adapter *match = NULL;
    if (pci && have_pci) {
        for (const auto &a : adapters) {
            if (a.pci && a.ven == p_local.properties.vendorID && a.dev == p_local.properties.deviceID &&
                a.pci_domain == pci->pciDomain && a.pci_bus == pci->pciBus &&
                a.pci_dev == pci->pciDevice && a.pci_func == pci->pciFunction) {
                match = &a;
                break;
            }
        }
    }
    if (!match && first_vd) match = first_vd;
    struct { DWORD lo; LONG hi; } luid = {};
    static_assert(sizeof luid == VK_LUID_SIZE, "LUID size mismatch");
    bool valid = false;
    if (match) {
        luid = { match->luid_low, match->luid_high };
        valid = true;
    } else if (!have_pci && !adapters.empty() && !adapters[0].pci) {
        luid = { adapters[0].luid_low, adapters[0].luid_high };
        valid = true;
    }
    if (!valid) return;
    uint32_t mask1 = 1;
    VkBool32 vtrue = VK_TRUE;
    if (id) {
        (void)tt_poke_copy(id->deviceLUID, &luid, sizeof id->deviceLUID);
        (void)tt_poke_copy(&id->deviceNodeMask, &mask1, sizeof mask1);
        (void)tt_poke_copy(&id->deviceLUIDValid, &vtrue, sizeof vtrue);
    }
    if (v11) {
        (void)tt_poke_copy(v11->deviceLUID, &luid, sizeof v11->deviceLUID);
        (void)tt_poke_copy(&v11->deviceNodeMask, &mask1, sizeof mask1);
        (void)tt_poke_copy(&v11->deviceLUIDValid, &vtrue, sizeof vtrue);
    }
}
static VKT_WINAPI void tt_vk_special_vkGetPhysicalDeviceProperties2(VkPhysicalDevice pd, VkPhysicalDeviceProperties2 *p)
{
    VkPhysicalDeviceProperties2 p_in = {};
    if (!p || !vk_can_write(p, sizeof *p) || !tt_peek_copy(&p_in, p, sizeof p_in) || !vk_pnext_writable(p_in.pNext)) return;
    PFN_vkGetPhysicalDeviceProperties2 real_fn = __atomic_load_n(&tt_real_vkGetPhysicalDeviceProperties2, __ATOMIC_ACQUIRE);
    { vk_nosuspend ns; real_fn(pd, p); }
    fix_device_luid(pd, p, real_fn);
}
static VKT_WINAPI void tt_vk_special_vkGetPhysicalDeviceProperties2KHR(VkPhysicalDevice pd, VkPhysicalDeviceProperties2 *p)
{
    VkPhysicalDeviceProperties2 p_in = {};
    if (!p || !vk_can_write(p, sizeof *p) || !tt_peek_copy(&p_in, p, sizeof p_in) || !vk_pnext_writable(p_in.pNext)) return;
    PFN_vkGetPhysicalDeviceProperties2KHR real_fn = __atomic_load_n(&tt_real_vkGetPhysicalDeviceProperties2KHR, __ATOMIC_ACQUIRE);
    { vk_nosuspend ns; real_fn(pd, p); }
    fix_device_luid(pd, p, real_fn);
}
static VKT_WINAPI void tt_vk_special_vkDestroySurfaceKHR(VkInstance i, VkSurfaceKHR s, const VkAllocationCallbacks *a)
{
    (void)a;
    void *wls = NULL;
    struct tt_wl_window *ww = NULL;
    struct tt_wl_child *child = NULL;
    bool keep = false;
    if (s) {
        keep = keep_for && !kept_child && surface_hwnd(s) == keep_for;
        wsi_surface_destroyed(s);
        surface_unmap(s, &wls, &ww, &child);
    }
    if (PFN_vkDestroySurfaceKHR fn = __atomic_load_n(&tt_real_vkDestroySurfaceKHR, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; fn(i, s, NULL); }
    if (child) {
        if (keep && !tt_wl_vulkan_surface_dead(wls)) kept_child = child;
        else tt_wl_child_destroy(child);
        wsi_top_changed();
    } else if (wls) {
        tt_wl_vulkan_surface_release(ww, wls);
        wsi_top_changed();
    }
}

/* ------------------------------------------------------------------ debug callbacks (ms_abi -> host) */

typedef VkBool32 (WINAPI *ms_utils_cb)(VkDebugUtilsMessageSeverityFlagBitsEXT, VkDebugUtilsMessageTypeFlagsEXT, const VkDebugUtilsMessengerCallbackDataEXT *, void *);
typedef VkBool32 (WINAPI *ms_report_cb)(VkDebugReportFlagsEXT, VkDebugReportObjectTypeEXT, uint64_t, size_t, int32_t, const char *, const char *, void *);
struct cb_wrap { void *cb; void *user; cb_wrap *next; };
struct dbg_utils_rec { VkInstance inst; VkDebugUtilsMessengerEXT handle; cb_wrap *w; uint64_t gen; };
struct dbg_report_rec { VkInstance inst; VkDebugReportCallbackEXT handle; cb_wrap *w; uint64_t gen; };
struct inst_dbg_rec { VkInstance inst; std::vector<cb_wrap *> wraps; uint64_t gen; };
static std::vector<dbg_utils_rec> *dbg_utils_wraps(void) { struct tag {}; return vk_lazy_storage<std::vector<dbg_utils_rec>, tag>::get(); }
static std::vector<dbg_report_rec> *dbg_report_wraps(void) { struct tag {}; return vk_lazy_storage<std::vector<dbg_report_rec>, tag>::get(); }
static std::vector<inst_dbg_rec> *inst_dbg_wraps(void) { struct tag {}; return vk_lazy_storage<std::vector<inst_dbg_rec>, tag>::get(); }

static VkBool32 VKAPI_PTR utils_tramp(VkDebugUtilsMessageSeverityFlagBitsEXT s, VkDebugUtilsMessageTypeFlagsEXT t, const VkDebugUtilsMessengerCallbackDataEXT *d, void *u)
{
    cb_wrap *w = ((cb_wrap*)u);
    if (!w || !tt_code_callable(w->cb)) return VK_FALSE;
    tt_ensure_thread();
#ifndef __x86_64__   /* the callback data (object names with 64-bit handles) in the Windows layout */
    vk32_arena ar; vk32_arena_init(&ar);
    const VkDebugUtilsMessengerCallbackDataEXT *wd = (const VkDebugUtilsMessengerCallbackDataEXT *)vk32_to_win(&ar, VK32_S_VkDebugUtilsMessengerCallbackDataEXT, d, 1);
    vk32_chunk *chunks = ar.chunks;
    ar.chunks = NULL;
    auto free_chunks = [](void *p) {
        for (vk32_chunk *c = (vk32_chunk *)p; c;) { vk32_chunk *n = c->next; free(c); c = n; }
    };
    if (ar.oom) { free_chunks(chunks); return VK_FALSE; }   /* no message rather than a partial one */
    tt::UnwindUndo undo(chunks, free_chunks);
    VkBool32 r;
    { tt::AppCall app; r = ((ms_utils_cb)w->cb)(s, t, wd, w->user); }
    undo.end();
    free_chunks(chunks);
    return r;
#else
    tt::AppCall app;
    return ((ms_utils_cb)w->cb)(s, t, d, w->user);
#endif
}
static VkBool32 VKAPI_PTR report_tramp(VkDebugReportFlagsEXT f, VkDebugReportObjectTypeEXT ot, uint64_t o, size_t l, int32_t c, const char *p, const char *m, void *u)
{
    cb_wrap *w = ((cb_wrap*)u);
    if (!w || !tt_code_callable(w->cb)) return VK_FALSE;
    tt_ensure_thread();
    tt::AppCall app;
    return ((ms_report_cb)w->cb)(f, ot, o, l, c, p, m, w->user);
}
static VKT_WINAPI VkResult tt_vk_special_vkCreateDebugUtilsMessengerEXT(VkInstance i, const VkDebugUtilsMessengerCreateInfoEXT *ci, const VkAllocationCallbacks *a, VkDebugUtilsMessengerEXT *out)
{
    (void)a;
    VkDebugUtilsMessengerCreateInfoEXT c;
    if (!ci || !out || !tt_peek_copy(&c, ci, sizeof c)) return VK_ERROR_INITIALIZATION_FAILED;
    cb_wrap *w = ((cb_wrap*)malloc(sizeof *w));
    if (!w) return VK_ERROR_OUT_OF_HOST_MEMORY;
    w->cb = (void *)c.pfnUserCallback; w->user = c.pUserData; w->next = NULL;
    c.pfnUserCallback = utils_tramp; c.pUserData = w;
    VkDebugUtilsMessengerEXT handle = VK_NULL_HANDLE;
    VkResult r;
    { vk_nosuspend ns; r = __atomic_load_n(&tt_real_vkCreateDebugUtilsMessengerEXT, __ATOMIC_ACQUIRE)(i, &c, NULL, &handle); }
    if (r == VK_SUCCESS) {
        bool tracked = false;
        uint64_t my_gen = 0;
        {
            tt::SysvScopedLock l(vk_lock);
            auto *v = dbg_utils_wraps();
            if (tt::try_vec_grow(*v, v->size() + 1)) {
                my_gen = ++vk_reg_gen;
                v->push_back({ i, handle, w, my_gen });
                tracked = true;
            }
        }
        if (!tracked) {
            if (auto dfn = __atomic_load_n(&tt_real_vkDestroyDebugUtilsMessengerEXT, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; dfn(i, handle, NULL); }
            free(w);
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        if (!tt_poke_copy(out, &handle, sizeof handle)) {
            bool removed = false;
            {
                tt::SysvScopedLock l(vk_lock);
                auto *v = dbg_utils_wraps();
                for (size_t k = 0; k < v->size(); k++) {
                    if ((*v)[k].inst == i && (*v)[k].handle == handle && (*v)[k].w == w && (*v)[k].gen == my_gen) {
                        v->erase(v->begin() + (long)k);
                        removed = true;
                        break;
                    }
                }
            }
            if (removed) {
                if (auto dfn = __atomic_load_n(&tt_real_vkDestroyDebugUtilsMessengerEXT, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; dfn(i, handle, NULL); }
                free(w);
            }
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
    } else free(w);
    return r;
}
static VKT_WINAPI void tt_vk_special_vkDestroyDebugUtilsMessengerEXT(VkInstance i, VkDebugUtilsMessengerEXT m, const VkAllocationCallbacks *a)
{
    (void)a;
    if (!m) return;
    cb_wrap *w = NULL;
    {
        tt::SysvScopedLock l(vk_lock);
        auto *v = dbg_utils_wraps();
        for (size_t k = 0; k < v->size(); k++) {
            if ((*v)[k].inst == i && (*v)[k].handle == m) { w = (*v)[k].w; v->erase(v->begin() + (long)k); break; }
        }
    }
    if (!w) return;
    if (auto dfn = __atomic_load_n(&tt_real_vkDestroyDebugUtilsMessengerEXT, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; dfn(i, m, NULL); }
    free(w);
}
static VKT_WINAPI VkResult tt_vk_special_vkCreateDebugReportCallbackEXT(VkInstance i, const VkDebugReportCallbackCreateInfoEXT *ci, const VkAllocationCallbacks *a, VkDebugReportCallbackEXT *out)
{
    (void)a;
    VkDebugReportCallbackCreateInfoEXT c;
    if (!ci || !out || !tt_peek_copy(&c, ci, sizeof c)) return VK_ERROR_INITIALIZATION_FAILED;
    cb_wrap *w = ((cb_wrap*)malloc(sizeof *w));
    if (!w) return VK_ERROR_OUT_OF_HOST_MEMORY;
    w->cb = (void *)c.pfnCallback; w->user = c.pUserData; w->next = NULL;
    c.pfnCallback = report_tramp; c.pUserData = w;
    VkDebugReportCallbackEXT handle = VK_NULL_HANDLE;
    VkResult r;
    { vk_nosuspend ns; r = __atomic_load_n(&tt_real_vkCreateDebugReportCallbackEXT, __ATOMIC_ACQUIRE)(i, &c, NULL, &handle); }
    if (r == VK_SUCCESS) {
        bool tracked = false;
        uint64_t my_gen = 0;
        {
            tt::SysvScopedLock l(vk_lock);
            auto *v = dbg_report_wraps();
            if (tt::try_vec_grow(*v, v->size() + 1)) {
                my_gen = ++vk_reg_gen;
                v->push_back({ i, handle, w, my_gen });
                tracked = true;
            }
        }
        if (!tracked) {
            if (auto dfn = __atomic_load_n(&tt_real_vkDestroyDebugReportCallbackEXT, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; dfn(i, handle, NULL); }
            free(w);
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        if (!tt_poke_copy(out, &handle, sizeof handle)) {
            bool removed = false;
            {
                tt::SysvScopedLock l(vk_lock);
                auto *v = dbg_report_wraps();
                for (size_t k = 0; k < v->size(); k++) {
                    if ((*v)[k].inst == i && (*v)[k].handle == handle && (*v)[k].w == w && (*v)[k].gen == my_gen) {
                        v->erase(v->begin() + (long)k);
                        removed = true;
                        break;
                    }
                }
            }
            if (removed) {
                if (auto dfn = __atomic_load_n(&tt_real_vkDestroyDebugReportCallbackEXT, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; dfn(i, handle, NULL); }
                free(w);
            }
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
    } else free(w);
    return r;
}
static VKT_WINAPI void tt_vk_special_vkDestroyDebugReportCallbackEXT(VkInstance i, VkDebugReportCallbackEXT m, const VkAllocationCallbacks *a)
{
    (void)a;
    if (!m) return;
    cb_wrap *w = NULL;
    {
        tt::SysvScopedLock l(vk_lock);
        auto *v = dbg_report_wraps();
        for (size_t k = 0; k < v->size(); k++) {
            if ((*v)[k].inst == i && (*v)[k].handle == m) { w = (*v)[k].w; v->erase(v->begin() + (long)k); break; }
        }
    }
    if (!w) return;
    if (auto dfn = __atomic_load_n(&tt_real_vkDestroyDebugReportCallbackEXT, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; dfn(i, m, NULL); }
    free(w);
}

/* ------------------------------------------------------------------ instance / device */

static VKT_WINAPI VkResult tt_vk_special_vkEnumerateInstanceVersion(uint32_t *v)
{
    if (!v || !vk_can_write(v, sizeof *v)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (!vk_load()) return VK_ERROR_INITIALIZATION_FAILED;
    PFN_vkEnumerateInstanceVersion fn = __atomic_load_n(&tt_real_vkEnumerateInstanceVersion, __ATOMIC_ACQUIRE);
    uint32_t ver = VK_API_VERSION_1_0;
    VkResult r = VK_SUCCESS;
    if (fn) { vk_nosuspend ns; r = fn(&ver); }
    if (r == VK_SUCCESS && !tt_poke_copy(v, &ver, sizeof ver)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    return r;
}
static VKT_WINAPI VkResult tt_vk_special_vkEnumerateInstanceLayerProperties(uint32_t *n, VkLayerProperties *p)
{
    (void)p;
    if (!vk_load()) return VK_ERROR_INITIALIZATION_FAILED;
    /* Do not leak host Linux layers (VK_LAYER_MESA_*, host Steam overlay, etc.) to Windows programs (Wine parity) */
    uint32_t zero = 0;
    if (!n || !tt_poke_copy(n, &zero, sizeof zero)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    return VK_SUCCESS;
}
static VKT_WINAPI TT_NOSP VkResult tt_vk_special_vkEnumerateDeviceLayerProperties(VkPhysicalDevice pd, uint32_t *n, VkLayerProperties *p)
{
    (void)pd; (void)p;
    uint32_t zero = 0;
    if (!n || !tt_poke_copy(n, &zero, sizeof zero)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    return VK_SUCCESS;
}

static VkResult filter_extensions(VkExtensionProperties *all, uint32_t total, uint32_t *n, VkExtensionProperties *out, bool add_win32)
{
    uint32_t guest_n = 0;
    if (!n || !vk_can_write(n, sizeof *n) || (out && !tt_peek_copy(&guest_n, n, sizeof guest_n)))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    uint32_t k = 0;
    size_t alloc_cnt = 0, alloc_bytes = 0;
    if (!tt::checked_add((size_t)total, (size_t)12, &alloc_cnt) ||
        !tt::checked_mul(alloc_cnt, sizeof(VkExtensionProperties), &alloc_bytes))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    VkExtensionProperties *res = (VkExtensionProperties *)malloc(alloc_bytes);
    if (!res) return VK_ERROR_OUT_OF_HOST_MEMORY;
    bool had_wayland = false;
    bool had_ext_mem_caps = false, has_nv_ext_mem_caps = false;
    bool had_ext_mem_fd = false, had_ext_sem_fd = false, had_ext_fence_fd = false;
    bool has_ext_mem_win32 = false, has_ext_sem_win32 = false, has_ext_fence_win32 = false;
    bool has_khr_keyed_mutex = false, has_nv_keyed_mutex = false;
    bool has_nv_ext_mem = false, has_nv_ext_mem_win32 = false;
    for (uint32_t i = 0; i < total; i++) {
        const char *en = all[i].extensionName;
        if (!strcmp(en, "VK_KHR_wayland_surface") || !strcmp(en, "VK_EXT_headless_surface")) had_wayland = true;
        if (!strcmp(en, "VK_KHR_external_memory_capabilities")) had_ext_mem_caps = true;
        if (!strcmp(en, "VK_NV_external_memory_capabilities")) has_nv_ext_mem_caps = true;
        if (!strcmp(en, "VK_KHR_external_memory_fd")) had_ext_mem_fd = true;
        if (!strcmp(en, "VK_KHR_external_semaphore_fd")) had_ext_sem_fd = true;
        if (!strcmp(en, "VK_KHR_external_fence_fd")) had_ext_fence_fd = true;
        if (!strcmp(en, "VK_KHR_external_memory_win32")) has_ext_mem_win32 = true;
        if (!strcmp(en, "VK_KHR_external_semaphore_win32")) has_ext_sem_win32 = true;
        if (!strcmp(en, "VK_KHR_external_fence_win32")) has_ext_fence_win32 = true;
        if (!strcmp(en, "VK_KHR_win32_keyed_mutex")) has_khr_keyed_mutex = true;
        if (!strcmp(en, "VK_NV_win32_keyed_mutex")) has_nv_keyed_mutex = true;
        if (!strcmp(en, "VK_NV_external_memory")) has_nv_ext_mem = true;
        if (!strcmp(en, "VK_NV_external_memory_win32")) has_nv_ext_mem_win32 = true;
        if (!hidden_ext(en)) res[k++] = all[i];
    }
    auto push_synth = [&](const char *name, uint32_t ver) {
        memset(&res[k], 0, sizeof res[k]);
        strcpy(res[k].extensionName, name);
        res[k].specVersion = ver;
        k++;
    };
    if (add_win32) {
        if (had_wayland) push_synth("VK_KHR_win32_surface", 6);
        uint32_t inst_ver = VK_API_VERSION_1_0;
        PFN_vkEnumerateInstanceVersion eiv = __atomic_load_n(&tt_real_vkEnumerateInstanceVersion, __ATOMIC_ACQUIRE);
        if (eiv) { vk_nosuspend ns; eiv(&inst_ver); }
        if ((had_ext_mem_caps || inst_ver >= VK_API_VERSION_1_1) && !has_nv_ext_mem_caps)
            push_synth("VK_NV_external_memory_capabilities", 1);
    } else {
        if (had_ext_mem_fd) {
            if (!has_ext_mem_win32) push_synth("VK_KHR_external_memory_win32", 1);
            if (!has_khr_keyed_mutex) push_synth("VK_KHR_win32_keyed_mutex", 1);
            if (!has_nv_keyed_mutex) push_synth("VK_NV_win32_keyed_mutex", 2);
            if (!has_nv_ext_mem) push_synth("VK_NV_external_memory", 1);
            if (!has_nv_ext_mem_win32) push_synth("VK_NV_external_memory_win32", 1);
        }
        if (had_ext_sem_fd && !has_ext_sem_win32) push_synth("VK_KHR_external_semaphore_win32", 1);
        if (had_ext_fence_fd && !has_ext_fence_win32) push_synth("VK_KHR_external_fence_win32", 1);
    }
    VkResult r = VK_SUCCESS;
    if (!out) {
        if (!tt_poke_copy(n, &k, sizeof k)) r = VK_ERROR_OUT_OF_HOST_MEMORY;
    } else {
        uint32_t c = guest_n < k ? guest_n : k;
        size_t out_bytes = 0;
        if (c && (!tt::checked_mul((size_t)c, sizeof *res, &out_bytes) ||
                  !vk_can_write(out, out_bytes) ||
                  !tt_poke_copy(out, res, out_bytes))) {
            r = VK_ERROR_OUT_OF_HOST_MEMORY;
        } else {
            if (c < k) r = VK_INCOMPLETE;
            if (!tt_poke_copy(n, &c, sizeof c)) r = VK_ERROR_OUT_OF_HOST_MEMORY;
        }
    }
    free(res);
    return r;
}

static VKT_WINAPI VkResult tt_vk_special_vkEnumerateInstanceExtensionProperties(const char *layer, uint32_t *n, VkExtensionProperties *p)
{
    if (!vk_load()) return VK_ERROR_INITIALIZATION_FAILED;
    if (layer) return VK_ERROR_LAYER_NOT_PRESENT;
    uint32_t cap = 0;
    if (!n || !vk_can_write(n, sizeof *n) || (p && !tt_peek_copy(&cap, n, sizeof cap)))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (p && cap && !vk_can_write_array(p, cap)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    PFN_vkEnumerateInstanceExtensionProperties fn = __atomic_load_n(&tt_real_vkEnumerateInstanceExtensionProperties, __ATOMIC_ACQUIRE);
    uint32_t total = 0;
    VkResult r;
    { vk_nosuspend ns; r = fn(NULL, &total, NULL); }
    if (r != VK_SUCCESS) return r;
    size_t acnt = 0, abytes = 0;
    if (!tt::checked_add((size_t)total, (size_t)1, &acnt) ||
        !tt::checked_mul(acnt, sizeof(VkExtensionProperties), &abytes))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    VkExtensionProperties *all = (VkExtensionProperties *)calloc(acnt, sizeof *all);
    if (!all) return VK_ERROR_OUT_OF_HOST_MEMORY;
    uint32_t alloc_total = total;
    { vk_nosuspend ns; r = fn(NULL, &total, all); }   /* (VK_INCOMPLETE: an ICD changed meanwhile, total holds what came) */
    if (r < 0) { free(all); return r; }
    if (total > alloc_total) total = alloc_total;
    r = filter_extensions(all, total, n, p, true);
    free(all);
    return r;
}
static VKT_WINAPI VkResult tt_vk_special_vkEnumerateDeviceExtensionProperties(VkPhysicalDevice pd, const char *layer, uint32_t *n, VkExtensionProperties *p)
{
    if (layer) return VK_ERROR_LAYER_NOT_PRESENT;
    uint32_t cap = 0;
    if (!n || !vk_can_write(n, sizeof *n) || (p && !tt_peek_copy(&cap, n, sizeof cap)))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (p && cap && !vk_can_write_array(p, cap)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    PFN_vkEnumerateDeviceExtensionProperties fn = __atomic_load_n(&tt_real_vkEnumerateDeviceExtensionProperties, __ATOMIC_ACQUIRE);
    uint32_t total = 0;
    VkResult r;
    { vk_nosuspend ns; r = fn(pd, NULL, &total, NULL); }
    if (r != VK_SUCCESS) return r;
    size_t acnt = 0, abytes = 0;
    if (!tt::checked_add((size_t)total, (size_t)1, &acnt) ||
        !tt::checked_mul(acnt, sizeof(VkExtensionProperties), &abytes))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    VkExtensionProperties *all = (VkExtensionProperties *)calloc(acnt, sizeof *all);
    if (!all) return VK_ERROR_OUT_OF_HOST_MEMORY;
    uint32_t alloc_total = total;
    { vk_nosuspend ns; r = fn(pd, NULL, &total, all); }   /* (VK_INCOMPLETE: an ICD changed meanwhile, total holds what came) */
    if (r < 0) { free(all); return r; }
    if (total > alloc_total) total = alloc_total;
    r = filter_extensions(all, total, n, p, false);
    free(all);
    return r;
}

/* called under vk_lock */
static void resolve_instance_functions(VkInstance inst)
{
    for (int i = 0; i < TT_VK_NFUNCS; i++) {
        if (tt_vk_funcs[i].level == 0 || dev_state[i] != DEV_INIT) continue;
        void *f = (void *)host_gipa(inst, tt_vk_funcs[i].name);
        if (f) vk_store_real_locked(i, f);   /* loader trampolines: valid for every device */
    }
}
/* called under vk_lock when an instance is destroyed while others remain live */
static void resolve_remaining_instances_locked(void)
{
    auto *v = live_instances();
    if (v->empty()) return;
    for (int i = 0; i < TT_VK_NFUNCS; i++) {
        if (tt_vk_funcs[i].level == 0 || dev_state[i] != DEV_INIT) continue;
        void *f = NULL;
        for (auto it = v->rbegin(); it != v->rend(); ++it) {
            f = (void *)host_gipa(it->inst, tt_vk_funcs[i].name);
            if (f) break;
        }
        if (f) vk_store_real_locked(i, f);
    }
}
static __attribute__((noinline)) void vk_log_exts(const char *what, VkResult r, const char *extra, const char *const *exts, uint32_t n)
{
    std::string list;
    if (!exts) {
        list = n ? "(null)" : "";
    } else {
        uint32_t lim = n > 64 ? 64 : n;
        for (uint32_t i = 0; i < lim; i++) {
            if (i) list += ',';
            const char *e = NULL;
            if (!vk_read_val(&exts[i], &e)) { list += "(bad)"; break; }
            list += (e && vk_cstr_readable(e)) ? e : (e ? "(bad)" : "(null)");
        }
        if (n > lim) list += ",...";
    }
    if (extra) tt_log("%s -> %d (surface: %s, %u exts: [%s])\n", what, (int)r, extra, n, list.c_str());
    else tt_log("%s -> %d (%u exts: [%s])\n", what, (int)r, n, list.c_str());
}

/* caller holds vk_lock; drains all per-instance tracking state after erasing i from live_instances() */
static void vk_detach_instance_locked(VkInstance i, uint64_t inst_gen, cb_wrap **to_free)
{
    auto *pm = phys_dev_insts();
    for (auto pit = pm->begin(); pit != pm->end(); )
        pit = (pit->second == i) ? pm->erase(pit) : std::next(pit);
    auto *iv = inst_dbg_wraps();
    for (size_t k = 0; k < iv->size();) {
        if ((*iv)[k].inst == i && (*iv)[k].gen == inst_gen) {
            for (cb_wrap *w : (*iv)[k].wraps) { w->next = *to_free; *to_free = w; }
            iv->erase(iv->begin() + (long)k);
        } else k++;
    }
    auto *uv = dbg_utils_wraps();
    for (size_t k = 0; k < uv->size();) {
        if ((*uv)[k].inst == i) { (*uv)[k].w->next = *to_free; *to_free = (*uv)[k].w; uv->erase(uv->begin() + (long)k); }
        else k++;
    }
    auto *rv = dbg_report_wraps();
    for (size_t k = 0; k < rv->size();) {
        if ((*rv)[k].inst == i) { (*rv)[k].w->next = *to_free; *to_free = (*rv)[k].w; rv->erase(rv->begin() + (long)k); }
        else k++;
    }
}

static VKT_WINAPI VkResult tt_vk_special_vkCreateInstance(const VkInstanceCreateInfo *ci, const VkAllocationCallbacks *a, VkInstance *out)
{
    (void)a;
    VkInstanceCreateInfo c;
    if (!ci || !out) return VK_ERROR_INITIALIZATION_FAILED;
    if (!tt_peek_copy(&c, ci, sizeof c) || !vk_can_write(out, sizeof *out)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (!vk_load()) { tt_vk_failed(VK_ERROR_INITIALIZATION_FAILED); return VK_ERROR_INITIALIZATION_FAILED; }
    if (c.enabledLayerCount) {
        TT_TRACE("vkCreateInstance: explicit layers not supported (%u requested) -> VK_ERROR_LAYER_NOT_PRESENT\n", c.enabledLayerCount);
        return VK_ERROR_LAYER_NOT_PRESENT;
    }
    uint32_t in_ext_count = c.enabledExtensionCount;
    const char *const *in_exts = c.ppEnabledExtensionNames;
    const void *orig_pnext = c.pNext;
    if (!vk_can_read_array(in_exts, in_ext_count)) return VK_ERROR_INITIALIZATION_FAILED;
    if (orig_pnext && !vk_pnext_readable(orig_pnext)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    char eng_buf[16] = "";
    VkApplicationInfo app_snap = {};
    if (c.pApplicationInfo) {
        if (!vk_read_val(c.pApplicationInfo, &app_snap)) return VK_ERROR_OUT_OF_HOST_MEMORY;
        if (app_snap.pNext && !vk_pnext_readable(app_snap.pNext)) return VK_ERROR_OUT_OF_HOST_MEMORY;
        if (app_snap.pApplicationName && !vk_cstr_readable(app_snap.pApplicationName))
            return VK_ERROR_INITIALIZATION_FAILED;
        if (app_snap.pEngineName) {
            if (!vk_cstr_readable(app_snap.pEngineName)) return VK_ERROR_INITIALIZATION_FAILED;
            for (size_t i = 0; i < sizeof eng_buf - 1; i++) {
                uint8_t ch = 0;
                if (!tt_peek_u8(app_snap.pEngineName + i, &ch)) break;
                eng_buf[i] = (char)ch;
                if (!ch) break;
            }
            eng_buf[sizeof eng_buf - 1] = 0;
        }
        c.pApplicationInfo = &app_snap;
    }
    bool wayland = tt_wl_available();
    c.enabledLayerCount = 0; c.ppEnabledLayerNames = NULL;
    size_t ext_cnt = 0, ext_bytes = 0;
    if (!tt::checked_add((size_t)in_ext_count, (size_t)2, &ext_cnt) ||
        !tt::checked_mul(ext_cnt, sizeof(char *), &ext_bytes))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    const char **exts = (const char **)calloc(ext_cnt, sizeof(char *));
    if (!exts) return VK_ERROR_OUT_OF_HOST_MEMORY;
    uint32_t n = 0;
    bool need_surface = false;
    for (uint32_t i = 0; i < in_ext_count; i++) {
        const char *e = NULL;
        if (!vk_read_val(&in_exts[i], &e)) { free(exts); return VK_ERROR_INITIALIZATION_FAILED; }
        if (!e) continue;
        if (!vk_cstr_readable(e)) { free(exts); return VK_ERROR_INITIALIZATION_FAILED; }
        if (hidden_ext(e)) { free(exts); return VK_ERROR_EXTENSION_NOT_PRESENT; }
        if (!strcmp(e, "VK_KHR_win32_surface")) { exts[n++] = wayland ? "VK_KHR_wayland_surface" : "VK_EXT_headless_surface"; need_surface = true; }
        else if (!strcmp(e, "VK_NV_external_memory_capabilities")) { /* handled by Titania */ }
        else exts[n++] = e;
    }
    /* windows of other processes get headless surfaces (Titania's own swapchains) */
    if (need_surface && wayland) {
        PFN_vkEnumerateInstanceExtensionProperties eiep = __atomic_load_n(&tt_real_vkEnumerateInstanceExtensionProperties, __ATOMIC_ACQUIRE);
        uint32_t total = 0;
        VkResult erc = VK_ERROR_INITIALIZATION_FAILED;
        if (eiep) { vk_nosuspend ns; erc = eiep(NULL, &total, NULL); }
        if (erc == VK_SUCCESS && total > 0) {
            size_t hbytes = 0;
            if (tt::checked_mul((size_t)total, sizeof(VkExtensionProperties), &hbytes)) {
                std::unique_ptr<VkExtensionProperties[]> all(new (std::nothrow) VkExtensionProperties[total]);
                if (all) {
                    uint32_t cap = total;
                    VkResult erc2;
                    { vk_nosuspend ns; erc2 = eiep(NULL, &total, all.get()); }
                    if (erc2 >= 0) {
                        if (total > cap) total = cap;
                        for (uint32_t i = 0; i < total; i++)
                            if (!strcmp(all[i].extensionName, "VK_EXT_headless_surface")) { exts[n++] = "VK_EXT_headless_surface"; break; }
                    }
                }
            }
        }
    }
    c.enabledExtensionCount = n; c.ppEnabledExtensionNames = exts;
    /* Walk the ENTIRE ci->pNext chain to wrap every chained debug messenger / debug report callback
     * (even when preceded by VkValidationFeaturesEXT, VkLayerSettingsCreateInfoEXT, etc.). Known
     * intermediate structs before the last debug struct are cloned so caller memory is never mutated;
     * any tail after the last debug struct is linked directly. Because the host loader may also invoke
     * create-time debug callbacks during vkDestroyInstance, keep wraps until vkDestroyInstance on success. */
    int last_dbg = -1, node_idx = 0;
    for (const VkBaseInStructure *s = (const VkBaseInStructure *)orig_pnext; s; node_idx++) {
        VkBaseInStructure hdr;
        if (!vk_read_val(s, &hdr)) { free(exts); return VK_ERROR_INITIALIZATION_FAILED; }
        if (hdr.sType == VK_STRUCTURE_TYPE_DEBUG_UTILS_MESSENGER_CREATE_INFO_EXT ||
            hdr.sType == VK_STRUCTURE_TYPE_DEBUG_REPORT_CALLBACK_CREATE_INFO_EXT)
            last_dbg = node_idx;
        s = hdr.pNext;
    }
    std::optional<std::deque<VkDebugUtilsMessengerCreateInfoEXT>> dbg_utils_copies;
    std::optional<std::deque<VkDebugReportCallbackCreateInfoEXT>> dbg_report_copies;
    std::optional<std::deque<std::vector<char>>> other_copies;
    std::vector<cb_wrap *> ci_wraps;
    if (last_dbg >= 0) {
        c.pNext = NULL;
        const void **tail = &c.pNext;
        const void *after_last = NULL;
        int idx = 0;
        for (const VkBaseInStructure *s = (const VkBaseInStructure *)orig_pnext; s && idx <= last_dbg; idx++) {
            VkBaseInStructure hdr;
            if (!vk_read_val(s, &hdr)) {
                for (cb_wrap *pw : ci_wraps) free(pw);
                free(exts);
                return VK_ERROR_OUT_OF_HOST_MEMORY;
            }
            if (idx == last_dbg) after_last = hdr.pNext;
            if (hdr.sType == VK_STRUCTURE_TYPE_DEBUG_UTILS_MESSENGER_CREATE_INFO_EXT) {
                VkDebugUtilsMessengerCreateInfoEXT du;
                if (!vk_read_val((const VkDebugUtilsMessengerCreateInfoEXT *)s, &du)) {
                    for (cb_wrap *pw : ci_wraps) free(pw);
                    free(exts);
                    return VK_ERROR_OUT_OF_HOST_MEMORY;
                }
                if (!vk_try_opt_deque_init(dbg_utils_copies) || !tt::try_deque_push_ok(*dbg_utils_copies)) {
                    for (cb_wrap *pw : ci_wraps) free(pw);
                    free(exts);
                    return VK_ERROR_OUT_OF_HOST_MEMORY;
                }
                dbg_utils_copies->push_back(du);
                auto &d = dbg_utils_copies->back();
                d.pNext = NULL;
                if (d.pfnUserCallback) {
                    cb_wrap *w = (cb_wrap *)malloc(sizeof *w);
                    if (!w || !tt::try_vec_grow(ci_wraps, ci_wraps.size() + 1)) {
                        free(w);
                        for (cb_wrap *pw : ci_wraps) free(pw);
                        free(exts);
                        return VK_ERROR_OUT_OF_HOST_MEMORY;
                    }
                    w->cb = (void *)d.pfnUserCallback; w->user = d.pUserData; w->next = NULL; ci_wraps.push_back(w); d.pfnUserCallback = utils_tramp; d.pUserData = w;
                }
                *tail = &d; tail = &d.pNext;
            } else if (hdr.sType == VK_STRUCTURE_TYPE_DEBUG_REPORT_CALLBACK_CREATE_INFO_EXT) {
                VkDebugReportCallbackCreateInfoEXT dr;
                if (!vk_read_val((const VkDebugReportCallbackCreateInfoEXT *)s, &dr)) {
                    for (cb_wrap *pw : ci_wraps) free(pw);
                    free(exts);
                    return VK_ERROR_OUT_OF_HOST_MEMORY;
                }
                if (!vk_try_opt_deque_init(dbg_report_copies) || !tt::try_deque_push_ok(*dbg_report_copies)) {
                    for (cb_wrap *pw : ci_wraps) free(pw);
                    free(exts);
                    return VK_ERROR_OUT_OF_HOST_MEMORY;
                }
                dbg_report_copies->push_back(dr);
                auto &d = dbg_report_copies->back();
                d.pNext = NULL;
                if (d.pfnCallback) {
                    cb_wrap *w = (cb_wrap *)malloc(sizeof *w);
                    if (!w || !tt::try_vec_grow(ci_wraps, ci_wraps.size() + 1)) {
                        free(w);
                        for (cb_wrap *pw : ci_wraps) free(pw);
                        free(exts);
                        return VK_ERROR_OUT_OF_HOST_MEMORY;
                    }
                    w->cb = (void *)d.pfnCallback; w->user = d.pUserData; w->next = NULL; ci_wraps.push_back(w); d.pfnCallback = report_tramp; d.pUserData = w;
                }
                *tail = &d; tail = &d.pNext;
            } else if (!ext_append_cloned_pnext(s, other_copies, &tail)) {
                for (cb_wrap *pw : ci_wraps) free(pw);
                free(exts);
                return VK_ERROR_OUT_OF_HOST_MEMORY;
            }
            s = hdr.pNext;
        }
        *tail = after_last;
    }
    VkInstance inst = VK_NULL_HANDLE;
    VkResult r;
    { vk_nosuspend ns; r = __atomic_load_n(&tt_real_vkCreateInstance, __ATOMIC_ACQUIRE)(&c, NULL, &inst); }
    free(exts);
    if (r == VK_SUCCESS) {
        const uint8_t d3d = !strncmp(eng_buf, "vkd3d", 5) ? 2 : !strcmp(eng_buf, "DXVK") ? 1 : 0;
        bool tracked = false;
        uint64_t my_gen = 0;
        {
            tt::SysvScopedLock l(vk_lock);
            PFN_vkGetPhysicalDeviceWaylandPresentationSupportKHR wl_sup =
                (PFN_vkGetPhysicalDeviceWaylandPresentationSupportKHR)host_gipa(inst, "vkGetPhysicalDeviceWaylandPresentationSupportKHR");
            auto *lv = live_instances();
            auto *iv = inst_dbg_wraps();
            if (tt::try_vec_grow(*lv, lv->size() + 1) &&
                (ci_wraps.empty() || tt::try_vec_grow(*iv, iv->size() + 1))) {
                my_gen = ++vk_reg_gen;
                lv->push_back({ inst, wl_sup, d3d, my_gen });
                if (!ci_wraps.empty()) iv->push_back({ inst, std::move(ci_wraps), my_gen });
                resolve_instance_functions(inst);
                tracked = true;
            }
        }
        if (!tracked) {
            { vk_nosuspend ns; if (auto real_di = (PFN_vkDestroyInstance)host_gipa(inst, "vkDestroyInstance")) real_di(inst, NULL); }
            for (cb_wrap *w : ci_wraps) free(w);
            r = VK_ERROR_OUT_OF_HOST_MEMORY;
            tt_vk_failed(r);
        } else if (!tt_poke_copy(out, &inst, sizeof inst)) {
            bool removed = false;
            cb_wrap *to_free = NULL;
            {
                tt::SysvScopedLock l(vk_lock);
                auto *v = live_instances();
                for (auto it = v->begin(); it != v->end(); ++it) {
                    if (it->inst == inst && it->gen == my_gen) { v->erase(it); removed = true; break; }
                }
                if (removed) {
                    vk_detach_instance_locked(inst, my_gen, &to_free);
                    if (!v->empty()) resolve_remaining_instances_locked();
                }
            }
            if (removed) {
                { vk_nosuspend ns; if (auto real_di = (PFN_vkDestroyInstance)host_gipa(inst, "vkDestroyInstance")) real_di(inst, NULL); }
                {
                    tt::SysvScopedLock l(vk_lock);
                    if (live_instances()->empty()) dev_dispatch_reset_all_locked();
                }
                while (to_free) { cb_wrap *n = to_free->next; free(to_free); to_free = n; }
            }
            r = VK_ERROR_OUT_OF_HOST_MEMORY;
            tt_vk_failed(r);
        } else {
            tt_nostop_refresh();
        }
    } else {
        tt_vk_failed(r);
        for (cb_wrap *w : ci_wraps) free(w);
    }
    if (__builtin_expect(tt_debug, 0)) vk_log_exts("vkCreateInstance", r, wayland ? "wayland" : "headless", in_exts, in_ext_count);
    return r;
}
static VKT_WINAPI void tt_vk_special_vkDestroyInstance(VkInstance i, const VkAllocationCallbacks *a)
{
    (void)a;
    if (!i) return;
    bool removed = false;
    uint64_t inst_gen = 0;
    PFN_vkDestroyInstance real_di = NULL;
    cb_wrap *to_free = NULL;
    {
        tt::SysvScopedLock l(vk_lock);
        auto *v = live_instances();
        for (auto it = v->begin(); it != v->end(); ++it) {
            if (it->inst == i) { inst_gen = it->gen; v->erase(it); removed = true; break; }
        }
        if (removed) {
            vk_detach_instance_locked(i, inst_gen, &to_free);
            real_di = __atomic_load_n(&tt_real_vkDestroyInstance, __ATOMIC_ACQUIRE);
            if (!v->empty()) resolve_remaining_instances_locked();
        }
    }
    if (!removed) return;
    if (real_di) { vk_nosuspend ns; real_di(i, NULL); }
    /* Free ci->pNext debug callback wraps (and any un-destroyed messenger/report wraps for this instance)
     * AFTER host vkDestroyInstance finishes invoking create/destroy-time callbacks. */
    {
        tt::SysvScopedLock l(vk_lock);
        if (live_instances()->empty()) dev_dispatch_reset_all_locked();
    }
    while (to_free) { cb_wrap *n = to_free->next; free(to_free); to_free = n; }
}
/* ------------------------------------------------------------------ VK_KHR_external_{memory,semaphore,fence}_win32 */

/* Explicit Windows ABI structs (matching vulkan_win32.h on both x64 and MSVC i386 where 64-bit
 * non-dispatchable Vulkan handles are 8-byte aligned). */
struct VkImportMemoryWin32HandleInfoKHR_ {
    VkStructureType sType;
    const void *pNext;
    VkExternalMemoryHandleTypeFlagBits handleType;
    HANDLE handle;
    LPCWSTR name;
};
struct VkExportMemoryWin32HandleInfoKHR_ {
    VkStructureType sType;
    const void *pNext;
    const void *pAttributes;
    DWORD dwAccess;
    LPCWSTR name;
};
struct VkMemoryWin32HandlePropertiesKHR_ {
    VkStructureType sType;
    void *pNext;
    uint32_t memoryTypeBits;
};
struct VkMemoryGetWin32HandleInfoKHR_ {
    VkStructureType sType;
    const void *pNext;
    alignas(8) VkDeviceMemory memory;
    VkExternalMemoryHandleTypeFlagBits handleType;
};
struct VkImportSemaphoreWin32HandleInfoKHR_ {
    VkStructureType sType;
    const void *pNext;
    alignas(8) VkSemaphore semaphore;
    VkSemaphoreImportFlags flags;
    VkExternalSemaphoreHandleTypeFlagBits handleType;
    HANDLE handle;
    LPCWSTR name;
};
struct VkExportSemaphoreWin32HandleInfoKHR_ {
    VkStructureType sType;
    const void *pNext;
    const void *pAttributes;
    DWORD dwAccess;
    LPCWSTR name;
};
struct VkSemaphoreGetWin32HandleInfoKHR_ {
    VkStructureType sType;
    const void *pNext;
    alignas(8) VkSemaphore semaphore;
    VkExternalSemaphoreHandleTypeFlagBits handleType;
};
struct VkImportFenceWin32HandleInfoKHR_ {
    VkStructureType sType;
    const void *pNext;
    alignas(8) VkFence fence;
    VkFenceImportFlags flags;
    VkExternalFenceHandleTypeFlagBits handleType;
    HANDLE handle;
    LPCWSTR name;
};
struct VkExportFenceWin32HandleInfoKHR_ {
    VkStructureType sType;
    const void *pNext;
    const void *pAttributes;
    DWORD dwAccess;
    LPCWSTR name;
};
struct VkFenceGetWin32HandleInfoKHR_ {
    VkStructureType sType;
    const void *pNext;
    alignas(8) VkFence fence;
    VkExternalFenceHandleTypeFlagBits handleType;
};
struct VkWin32KeyedMutexAcquireReleaseInfoKHR_ {
    VkStructureType sType;
    const void *pNext;
    uint32_t acquireCount;
    const VkDeviceMemory *pAcquireSyncs;
    const uint64_t *pAcquireKeys;
    const uint32_t *pAcquireTimeouts;
    uint32_t releaseCount;
    const VkDeviceMemory *pReleaseSyncs;
    const uint64_t *pReleaseKeys;
};
struct VkWin32KeyedMutexAcquireReleaseInfoNV_ {
    VkStructureType sType;
    const void *pNext;
    uint32_t acquireCount;
    const VkDeviceMemory *pAcquireSyncs;
    const uint64_t *pAcquireKeys;
    const uint32_t *pAcquireTimeoutMilliseconds;
    uint32_t releaseCount;
    const VkDeviceMemory *pReleaseSyncs;
    const uint64_t *pReleaseKeys;
};
struct VkD3D12FenceSubmitInfoKHR_ {
    VkStructureType sType;
    const void *pNext;
    uint32_t waitSemaphoreValuesCount;
    const uint64_t *pWaitSemaphoreValues;
    uint32_t signalSemaphoreValuesCount;
    const uint64_t *pSignalSemaphoreValues;
};
struct VkImportMemoryWin32HandleInfoNV_ {
    VkStructureType sType;
    const void *pNext;
    VkExternalMemoryHandleTypeFlagsNV handleType;
    HANDLE handle;
};
struct VkExportMemoryWin32HandleInfoNV_ {
    VkStructureType sType;
    const void *pNext;
    const void *pAttributes;
    DWORD dwAccess;
};

static_assert(sizeof(VkImportMemoryWin32HandleInfoKHR_) == (TT_64 ? 40 : 20));
static_assert(sizeof(VkExportMemoryWin32HandleInfoKHR_) == (TT_64 ? 40 : 20));
static_assert(sizeof(VkMemoryWin32HandlePropertiesKHR_) == (TT_64 ? 24 : 12));
static_assert(sizeof(VkMemoryGetWin32HandleInfoKHR_) == (TT_64 ? 32 : 24));
static_assert(offsetof(VkMemoryGetWin32HandleInfoKHR_, memory) == (TT_64 ? 16 : 8));
static_assert(offsetof(VkMemoryGetWin32HandleInfoKHR_, handleType) == (TT_64 ? 24 : 16));
static_assert(sizeof(VkImportSemaphoreWin32HandleInfoKHR_) == (TT_64 ? 48 : 32));
static_assert(offsetof(VkImportSemaphoreWin32HandleInfoKHR_, semaphore) == (TT_64 ? 16 : 8));
static_assert(offsetof(VkImportSemaphoreWin32HandleInfoKHR_, handle) == (TT_64 ? 32 : 24));
static_assert(sizeof(VkExportSemaphoreWin32HandleInfoKHR_) == (TT_64 ? 40 : 20));
static_assert(sizeof(VkSemaphoreGetWin32HandleInfoKHR_) == (TT_64 ? 32 : 24));
static_assert(offsetof(VkSemaphoreGetWin32HandleInfoKHR_, semaphore) == (TT_64 ? 16 : 8));
static_assert(sizeof(VkImportFenceWin32HandleInfoKHR_) == (TT_64 ? 48 : 32));
static_assert(offsetof(VkImportFenceWin32HandleInfoKHR_, fence) == (TT_64 ? 16 : 8));
static_assert(offsetof(VkImportFenceWin32HandleInfoKHR_, handle) == (TT_64 ? 32 : 24));
static_assert(sizeof(VkExportFenceWin32HandleInfoKHR_) == (TT_64 ? 40 : 20));
static_assert(sizeof(VkFenceGetWin32HandleInfoKHR_) == (TT_64 ? 32 : 24));
static_assert(offsetof(VkFenceGetWin32HandleInfoKHR_, fence) == (TT_64 ? 16 : 8));
static_assert(sizeof(VkWin32KeyedMutexAcquireReleaseInfoKHR_) == (TT_64 ? 72 : 36));
static_assert(sizeof(VkWin32KeyedMutexAcquireReleaseInfoNV_) == (TT_64 ? 72 : 36));
static_assert(sizeof(VkD3D12FenceSubmitInfoKHR_) == (TT_64 ? 48 : 24));
static_assert(sizeof(VkImportMemoryWin32HandleInfoNV_) == (TT_64 ? 32 : 16));
static_assert(sizeof(VkExportMemoryWin32HandleInfoNV_) == (TT_64 ? 32 : 16));

static constexpr VkExternalMemoryHandleTypeFlagsNV NV_MEM_NT_BITS =
    VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT_NV |
    VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D11_IMAGE_BIT_NV;
static constexpr VkExternalMemoryHandleTypeFlagsNV NV_MEM_KMT_BITS =
    VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT_NV |
    VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D11_IMAGE_KMT_BIT_NV;
static constexpr VkExternalMemoryHandleTypeFlagsNV NV_MEM_ALL_BITS = NV_MEM_NT_BITS | NV_MEM_KMT_BITS;

static constexpr VkExternalMemoryHandleTypeFlags WIN32_MEM_NT_BITS =
    VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT |
    VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D11_TEXTURE_BIT |
    VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D12_HEAP_BIT |
    VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D12_RESOURCE_BIT;
static constexpr VkExternalMemoryHandleTypeFlags WIN32_MEM_KMT_BITS =
    VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT |
    VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D11_TEXTURE_KMT_BIT;
static constexpr VkExternalMemoryHandleTypeFlags WIN32_MEM_ALL_BITS = WIN32_MEM_NT_BITS | WIN32_MEM_KMT_BITS;
static constexpr VkExternalMemoryHandleTypeFlags WIN32_MEM_D3D11_BITS =
    VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D11_TEXTURE_BIT |
    VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D11_TEXTURE_KMT_BIT;
static constexpr VkExternalMemoryHandleTypeFlags WIN32_MEM_D3D12_BITS =
    VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D12_HEAP_BIT |
    VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D12_RESOURCE_BIT;
static constexpr VkExternalMemoryHandleTypeFlagsNV NV_MEM_D3D11_BITS =
    VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D11_IMAGE_BIT_NV |
    VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D11_IMAGE_KMT_BIT_NV;
static constexpr VkExternalMemoryHandleTypeFlags LINUX_MEM_HIDE_BITS =
    VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT |
    VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT;

static constexpr VkExternalSemaphoreHandleTypeFlags WIN32_SEM_NT_BITS =
    VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT |
    VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_D3D12_FENCE_BIT;
static constexpr VkExternalSemaphoreHandleTypeFlags WIN32_SEM_KMT_BITS =
    VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT;
static constexpr VkExternalSemaphoreHandleTypeFlags WIN32_SEM_ALL_BITS = WIN32_SEM_NT_BITS | WIN32_SEM_KMT_BITS;
static constexpr VkExternalSemaphoreHandleTypeFlags LINUX_SEM_HIDE_BITS =
    VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_FD_BIT |
    VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_SYNC_FD_BIT;

static constexpr VkExternalFenceHandleTypeFlags WIN32_FENCE_NT_BITS =
    VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT;
static constexpr VkExternalFenceHandleTypeFlags WIN32_FENCE_KMT_BITS =
    VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT;
static constexpr VkExternalFenceHandleTypeFlags WIN32_FENCE_ALL_BITS = WIN32_FENCE_NT_BITS | WIN32_FENCE_KMT_BITS;
static constexpr VkExternalFenceHandleTypeFlags LINUX_FENCE_HIDE_BITS =
    VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_FD_BIT |
    VK_EXTERNAL_FENCE_HANDLE_TYPE_SYNC_FD_BIT;

static inline bool ext_single_bit_in(uint32_t v, uint32_t mask)
{
    return v != 0 && (v & (v - 1u)) == 0 && (v & mask) == v;
}
static inline VkExternalMemoryHandleTypeFlags mem_types_to_host(VkExternalMemoryHandleTypeFlags f)
{
    if (f & WIN32_MEM_ALL_BITS) f = (f & ~WIN32_MEM_ALL_BITS) | VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT;
    return f;
}
static inline VkExternalMemoryHandleTypeFlags mem_types_to_win32(VkExternalMemoryHandleTypeFlags f)
{
    bool had_fd = (f & VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT) != 0;
    f &= ~LINUX_MEM_HIDE_BITS;
    if (had_fd) f |= WIN32_MEM_ALL_BITS;
    return f;
}
static inline VkExternalSemaphoreHandleTypeFlags sem_types_to_host(VkExternalSemaphoreHandleTypeFlags f)
{
    if (f & WIN32_SEM_ALL_BITS) f = (f & ~WIN32_SEM_ALL_BITS) | VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_FD_BIT;
    return f;
}
static inline VkExternalSemaphoreHandleTypeFlags sem_types_to_win32(VkExternalSemaphoreHandleTypeFlags f)
{
    bool had_fd = (f & VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_FD_BIT) != 0;
    f &= ~LINUX_SEM_HIDE_BITS;
    if (had_fd) f |= WIN32_SEM_ALL_BITS;
    return f;
}
static inline VkExternalFenceHandleTypeFlags fence_types_to_host(VkExternalFenceHandleTypeFlags f)
{
    if (f & WIN32_FENCE_ALL_BITS) f = (f & ~WIN32_FENCE_ALL_BITS) | VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_FD_BIT;
    return f;
}
static inline VkExternalFenceHandleTypeFlags fence_types_to_win32(VkExternalFenceHandleTypeFlags f)
{
    bool had_fd = (f & VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_FD_BIT) != 0;
    f &= ~LINUX_FENCE_HIDE_BITS;
    if (had_fd) f |= WIN32_FENCE_ALL_BITS;
    return f;
}

struct ext_win32_dev {
    VkDevice dev;
    VkPhysicalDevice pd;
    bool ext_mem_win32;
    bool ext_nv_mem_win32;
    bool ext_keyed_mutex;
    bool ext_sem_win32;
    bool ext_fence_win32;
    PFN_vkGetMemoryFdKHR get_memory_fd;
    PFN_vkGetMemoryFdPropertiesKHR get_memory_fd_props;
    PFN_vkGetSemaphoreFdKHR get_semaphore_fd;
    PFN_vkImportSemaphoreFdKHR import_semaphore_fd;
    PFN_vkGetFenceFdKHR get_fence_fd;
    PFN_vkImportFenceFdKHR import_fence_fd;
};
struct ext_obj_key {
    VkDevice dev;
    uint64_t handle;
    bool operator==(const ext_obj_key &o) const { return dev == o.dev && handle == o.handle; }
};
struct ext_obj_key_hash {
    size_t operator()(const ext_obj_key &k) const {
        return std::hash<uintptr_t>{}((uintptr_t)k.dev) ^ (std::hash<uint64_t>{}(k.handle) * 0x9e3779b97f4a7c15ull);
    }
};
extern bool tt_sa_build_sd_for_type(int obj_type, int custom_kind, const void *sa, std::vector<BYTE> *out);
extern bool tt_kmt_export_vk_memory_sd(int fd, bool nt_handle, const WCHAR *name, DWORD access, bool inherit,
                                       const std::shared_ptr<kmt_mutex_obj> &km, const BYTE *sd_raw, size_t sd_len,
                                       HANDLE *out_handle, UINT *out_global_kmt, tt_object **out_obj = nullptr);
struct kmt_sync_obj;
extern std::shared_ptr<kmt_sync_obj> tt_kmt_sync_create_sw(uint64_t initial_value, bool is_timeline = true);
extern uint64_t tt_kmt_sync_get_value(const std::shared_ptr<kmt_sync_obj> &sync);
extern void tt_kmt_sync_signal(const std::shared_ptr<kmt_sync_obj> &sync, uint64_t value, bool allow_rewind = false);
extern int tt_kmt_sync_wait(const std::shared_ptr<kmt_sync_obj> *syncs, const uint64_t *values, uint32_t count,
                            bool wait_any, uint64_t timeout_ns, bool consume_binary = false);
extern bool tt_kmt_resolve_vk_semaphore(HANDLE handle, const WCHAR *name, bool nt_handle, int *out_fd,
                                        bool *out_sw_sem, std::shared_ptr<kmt_sync_obj> *out_sync,
                                        bool *out_is_timeline = nullptr);
extern bool tt_kmt_export_vk_semaphore_sd(int fd, bool nt_handle, const WCHAR *name, DWORD access, bool inherit,
                                          const BYTE *sd_raw, size_t sd_len, HANDLE *out_handle, UINT *out_global_kmt,
                                          bool sw_sem = false, uint64_t initial_value = 0,
                                          std::shared_ptr<kmt_sync_obj> *out_sync = nullptr,
                                          const std::shared_ptr<kmt_sync_obj> &existing_sync = nullptr,
                                          bool is_timeline = true, tt_object **out_obj = nullptr);
extern bool tt_kmt_export_vk_fence_sd(int fd, bool nt_handle, const WCHAR *name, DWORD access, bool inherit,
                                      const BYTE *sd_raw, size_t sd_len, HANDLE *out_handle, UINT *out_global_kmt,
                                      tt_object **out_obj = nullptr);

struct ext_export_meta {
    std::u16string name;
    DWORD access = 0;
    bool inherit = false;
    std::vector<BYTE> sd_raw;
    UINT kmt_handle = 0;
    UINT imp_kmt_handle = 0;
    int imp_fd_keep = -1;
    tt_object *nt_obj = nullptr;
    tt_object *nt_obj_km = nullptr;
    tt_object *imp_nt_pin = nullptr;
    DWORD nt_access = 0;
    DWORD nt_access_km = 0;
    bool nt_obj_pinned = false;
    bool nt_obj_km_pinned = false;
    uint32_t export_types = 0;
    uint32_t nv_export_types = 0;
    uint32_t imp_export_types = 0;
    uint32_t imp_nv_export_types = 0;
    bool sw_sem = false;
    bool is_timeline = false;
    uint64_t initial_value = 0;
    std::shared_ptr<kmt_mutex_obj> keyed_mutex;
    std::shared_ptr<kmt_sync_obj> sw_sync;
};
static vk_handle_bloom sw_sem_bloom;
static HANDLE ext_alloc_dup_nt(tt_object *obj, DWORD access, bool inherit, tt_object **out_hold)
{
    if (out_hold) *out_hold = nullptr;
    tt_object *hold = (out_hold && tt_object_try_ref(obj)) ? obj : nullptr;
    HANDLE h = tt_handle_alloc_counted(obj, access, inherit, /*counted=*/true);
    if (!h) {
        if (hold) tt_object_release(hold);
        tt_object_release(obj);
        return NULL;
    }
    if (out_hold) *out_hold = hold;
    return h;
}
static std::vector<ext_win32_dev> *ext_win32_devs(void)
{
    struct tag {};
    return vk_lazy_storage<std::vector<ext_win32_dev>, tag>::get();
}
static std::unordered_map<ext_obj_key, ext_export_meta, ext_obj_key_hash> *ext_mem_exports(void)
{
    struct tag {};
    return vk_lazy_storage<std::unordered_map<ext_obj_key, ext_export_meta, ext_obj_key_hash>, tag>::get();
}
static std::unordered_map<ext_obj_key, ext_export_meta, ext_obj_key_hash> *ext_sem_exports(void)
{
    struct tag {};
    return vk_lazy_storage<std::unordered_map<ext_obj_key, ext_export_meta, ext_obj_key_hash>, tag>::get();
}
static std::unordered_map<ext_obj_key, ext_export_meta, ext_obj_key_hash> *ext_fence_exports(void)
{
    struct tag {};
    return vk_lazy_storage<std::unordered_map<ext_obj_key, ext_export_meta, ext_obj_key_hash>, tag>::get();
}
static vk_handle_bloom ext_mem_bloom, ext_sem_bloom, ext_fence_bloom;
using ext_imp_kmt_map = std::unordered_map<UINT, std::vector<ext_obj_key>>;
static ext_imp_kmt_map *ext_mem_imp_kmts(void)
{
    struct tag {};
    return vk_lazy_storage<ext_imp_kmt_map, tag>::get();
}
static ext_imp_kmt_map *ext_sem_imp_kmts(void)
{
    struct tag {};
    return vk_lazy_storage<ext_imp_kmt_map, tag>::get();
}
static ext_imp_kmt_map *ext_fence_imp_kmts(void)
{
    struct tag {};
    return vk_lazy_storage<ext_imp_kmt_map, tag>::get();
}
static void ext_imp_kmt_add_locked(ext_imp_kmt_map *idx, UINT kmt_h, ext_obj_key key)
{
    if (!kmt_h) return;
    auto it = idx->find(kmt_h);
    if (it == idx->end()) {
        if (!tt::try_hash_insert_probe(*idx)) return;
        it = idx->emplace(kmt_h, std::vector<ext_obj_key>{}).first;
    }
    auto &v = it->second;
    if (tt::try_vec_grow(v, v.size() + 1u)) v.push_back(key);
    else if (v.empty()) idx->erase(it);
}
static void ext_imp_kmt_del_locked(ext_imp_kmt_map *idx, UINT kmt_h, ext_obj_key key)
{
    if (!kmt_h) return;
    auto it = idx->find(kmt_h);
    if (it == idx->end()) return;
    auto &v = it->second;
    for (size_t i = 0; i < v.size(); i++) {
        if (v[i] == key) { v[i] = v.back(); v.pop_back(); break; }
    }
    if (v.empty()) idx->erase(it);
}

static inline bool ext_mem_wants_km(const ext_win32_dev &d, uint32_t ht, bool is_nv)
{
    if (is_nv) return (ht & NV_MEM_D3D11_BITS) != 0 || d.ext_keyed_mutex;
    if (ht & WIN32_MEM_D3D12_BITS) return false;
    return (ht & WIN32_MEM_D3D11_BITS) != 0 || d.ext_keyed_mutex;
}

static VkResult ext_win32_translate_device_exts(const VkDeviceCreateInfo *ci, std::vector<const char *> *exts,
                                                bool *want_mem, bool *want_nv_mem, bool *want_km, bool *want_sem, bool *want_fence)
{
    *want_mem = *want_nv_mem = *want_km = *want_sem = *want_fence = false;
    exts->clear();
    if (!ci || !ci->enabledExtensionCount || !ci->ppEnabledExtensionNames) return VK_SUCCESS;
    size_t want_cap = 0;
    if (!tt::checked_add((size_t)ci->enabledExtensionCount, (size_t)3, &want_cap) ||
        !tt::try_vec_grow(*exts, want_cap))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    auto push_unique = [&](const char *name) -> bool {
        for (const char *e : *exts) if (!strcmp(e, name)) return true;
        if (!tt::try_vec_grow(*exts, exts->size() + 1)) return false;
        exts->push_back(name);
        return true;
    };
    for (uint32_t i = 0; i < ci->enabledExtensionCount; i++) {
        const char *e = NULL;
        if (!vk_read_val(&ci->ppEnabledExtensionNames[i], &e)) return VK_ERROR_INITIALIZATION_FAILED;
        if (!e) continue;
        if (!vk_cstr_readable(e)) return VK_ERROR_INITIALIZATION_FAILED;
        if (hidden_ext(e)) return VK_ERROR_EXTENSION_NOT_PRESENT;
        bool ok = true;
        if (!strcmp(e, "VK_KHR_external_memory_win32")) {
            *want_mem = true;
            ok = push_unique("VK_KHR_external_memory_fd");
        } else if (!strcmp(e, "VK_NV_external_memory_win32")) {
            *want_nv_mem = true;
            ok = push_unique("VK_KHR_external_memory_fd");
        } else if (!strcmp(e, "VK_NV_external_memory")) {
            ok = push_unique("VK_KHR_external_memory_fd");
        } else if (!strcmp(e, "VK_KHR_win32_keyed_mutex") || !strcmp(e, "VK_NV_win32_keyed_mutex")) {
            *want_km = true; /* handled by Titania */
        } else if (!strcmp(e, "VK_KHR_external_semaphore_win32")) {
            *want_sem = true;
            ok = push_unique("VK_KHR_external_semaphore_fd");
        } else if (!strcmp(e, "VK_KHR_external_fence_win32")) {
            *want_fence = true;
            ok = push_unique("VK_KHR_external_fence_fd");
        } else {
            ok = push_unique(e);
        }
        if (!ok) return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    return VK_SUCCESS;
}

static void ext_win32_device_created(VkDevice dev, VkPhysicalDevice pd, bool want_mem, bool want_nv_mem, bool want_km, bool want_sem, bool want_fence)
{
    if (!dev) return;
    ext_win32_dev rec = {};
    rec.dev = dev;
    rec.pd = pd;
    rec.ext_mem_win32 = want_mem;
    rec.ext_nv_mem_win32 = want_nv_mem;
    rec.ext_keyed_mutex = want_km;
    rec.ext_sem_win32 = want_sem;
    rec.ext_fence_win32 = want_fence;
    PFN_vkGetDeviceProcAddr real_gdpa = __atomic_load_n(&tt_real_vkGetDeviceProcAddr, __ATOMIC_ACQUIRE);
    if (real_gdpa) {
        vk_nosuspend ns;
        if (want_mem || want_nv_mem) {
            rec.get_memory_fd = (PFN_vkGetMemoryFdKHR)real_gdpa(dev, "vkGetMemoryFdKHR");
            rec.get_memory_fd_props = (PFN_vkGetMemoryFdPropertiesKHR)real_gdpa(dev, "vkGetMemoryFdPropertiesKHR");
        }
        if (want_sem) {
            rec.get_semaphore_fd = (PFN_vkGetSemaphoreFdKHR)real_gdpa(dev, "vkGetSemaphoreFdKHR");
            rec.import_semaphore_fd = (PFN_vkImportSemaphoreFdKHR)real_gdpa(dev, "vkImportSemaphoreFdKHR");
        }
        if (want_fence) {
            rec.get_fence_fd = (PFN_vkGetFenceFdKHR)real_gdpa(dev, "vkGetFenceFdKHR");
            rec.import_fence_fd = (PFN_vkImportFenceFdKHR)real_gdpa(dev, "vkImportFenceFdKHR");
        }
    }
    tt::SysvScopedLock l(vk_lock);
    if (tt::try_vec_grow(*ext_win32_devs(), ext_win32_devs()->size() + 1u))
        ext_win32_devs()->push_back(rec);
}

static inline void ext_drop_nt_obj(tt_object *o, bool pinned)
{
    if (!o) return;
    if (pinned) tt_object_handle_unpin(o);
    else tt_object_release(o);
}

static void ext_cache_nt_obj(std::unordered_map<ext_obj_key, ext_export_meta, ext_obj_key_hash> *m,
                             VkDevice dev, uint64_t vk_handle, HANDLE nt_h, bool pin_unnamed, bool is_km = false)
{
    DWORD acc = 0;
    tt_object *obj = tt_handle_get_ms(nt_h, TT_OBJ_CUSTOM, &acc);
    if (!obj) return;
    if (obj->u.custom.kind != TT_KMT_NT_KIND) { tt_object_release(obj); return; }
    bool pinned = pin_unnamed && tt_object_handle_pin(obj);
    tt_object *drop_unpin = nullptr;
    tt_object *drop_ref = obj;
    {
        tt::SysvScopedLock l(vk_lock);
        auto it = m->find({ dev, vk_handle });
        if (it != m->end()) {
            tt_object *&slot = is_km ? it->second.nt_obj_km : it->second.nt_obj;
            DWORD &acc_slot = is_km ? it->second.nt_access_km : it->second.nt_access;
            bool &pin_slot = is_km ? it->second.nt_obj_km_pinned : it->second.nt_obj_pinned;
            if (!slot) {
                slot = obj;
                acc_slot = acc;
                pin_slot = pinned;
                if (!pinned) drop_ref = nullptr;
            } else if (pinned) {
                drop_unpin = obj;
            }
        } else if (pinned) {
            drop_unpin = obj;
        }
    }
    if (drop_unpin) tt_object_handle_unpin(drop_unpin);
    if (drop_ref) tt_object_release(drop_ref);
}

static bool ext_transfer_kmt_locked(std::unordered_map<ext_obj_key, ext_export_meta, ext_obj_key_hash> *mm,
                                    ext_imp_kmt_map *idx, UINT kmt_h)
{
    auto iit = idx->find(kmt_h);
    if (iit == idx->end()) return false;
    auto &v = iit->second;
    while (!v.empty()) {
        ext_obj_key key = v.back();
        v.pop_back();
        auto mit = mm->find(key);
        if (mit != mm->end() && mit->second.imp_kmt_handle == kmt_h && !mit->second.kmt_handle) {
            mit->second.kmt_handle = kmt_h;
            mit->second.imp_kmt_handle = 0;
            if (v.empty()) idx->erase(iit);
            return true;
        }
    }
    idx->erase(iit);
    return false;
}

static void ext_win32_device_destroyed(VkDevice dev)
{
    if (!dev) return;
    std::vector<UINT> mem_kmts, sem_kmts, fence_kmts;
    std::vector<int> drop_imp_fds;
    std::vector<std::pair<tt_object *, bool>> drop_nt_objs;
    std::vector<tt_object *> drop_imp_pins;
    std::vector<std::shared_ptr<kmt_mutex_obj>> drop_kms;
    std::vector<std::shared_ptr<kmt_sync_obj>> drop_sw_syncs;
    {
        tt::SysvScopedLock l(vk_lock);
        auto *dv = ext_win32_devs();
        for (size_t i = 0; i < dv->size(); i++) {
            if ((*dv)[i].dev == dev) { dv->erase(dv->begin() + (long)i); break; }
        }
        auto *mm = ext_mem_exports();
        auto *mi = ext_mem_imp_kmts();
        for (auto it = mm->begin(); it != mm->end(); ) {
            if (it->first.dev == dev) {
                ext_obj_key key = it->first;
                UINT imp_kmt = it->second.imp_kmt_handle;
                if (it->second.kmt_handle && tt::try_vec_grow(mem_kmts, mem_kmts.size() + 1u))
                    mem_kmts.push_back(it->second.kmt_handle);
                if (it->second.imp_fd_keep >= 0 && tt::try_vec_grow(drop_imp_fds, drop_imp_fds.size() + 1u))
                    drop_imp_fds.push_back(it->second.imp_fd_keep);
                if (it->second.nt_obj && tt::try_vec_grow(drop_nt_objs, drop_nt_objs.size() + 1u))
                    drop_nt_objs.push_back({ it->second.nt_obj, it->second.nt_obj_pinned });
                if (it->second.nt_obj_km && tt::try_vec_grow(drop_nt_objs, drop_nt_objs.size() + 1u))
                    drop_nt_objs.push_back({ it->second.nt_obj_km, it->second.nt_obj_km_pinned });
                if (it->second.imp_nt_pin && tt::try_vec_grow(drop_imp_pins, drop_imp_pins.size() + 1u))
                    drop_imp_pins.push_back(it->second.imp_nt_pin);
                if (it->second.keyed_mutex && tt::try_vec_grow(drop_kms, drop_kms.size() + 1u))
                    drop_kms.push_back(std::move(it->second.keyed_mutex));
                it = mm->erase(it);
                ext_imp_kmt_del_locked(mi, imp_kmt, key);
                ext_mem_bloom.remove_locked(key.handle);
            } else ++it;
        }
        /* Keep exported KMT handles alive while any other in-process imported object references them. */
        for (UINT &h : mem_kmts) {
            if (h && ext_transfer_kmt_locked(mm, mi, h)) h = 0;
        }
        auto *sm = ext_sem_exports();
        auto *si = ext_sem_imp_kmts();
        for (auto it = sm->begin(); it != sm->end(); ) {
            if (it->first.dev == dev) {
                ext_obj_key key = it->first;
                UINT imp_kmt = it->second.imp_kmt_handle;
                bool had_sw = it->second.sw_sync != nullptr;
                if (it->second.kmt_handle && tt::try_vec_grow(sem_kmts, sem_kmts.size() + 1u))
                    sem_kmts.push_back(it->second.kmt_handle);
                if (it->second.imp_fd_keep >= 0 && tt::try_vec_grow(drop_imp_fds, drop_imp_fds.size() + 1u))
                    drop_imp_fds.push_back(it->second.imp_fd_keep);
                if (it->second.nt_obj && tt::try_vec_grow(drop_nt_objs, drop_nt_objs.size() + 1u))
                    drop_nt_objs.push_back({ it->second.nt_obj, it->second.nt_obj_pinned });
                if (it->second.imp_nt_pin && tt::try_vec_grow(drop_imp_pins, drop_imp_pins.size() + 1u))
                    drop_imp_pins.push_back(it->second.imp_nt_pin);
                if (it->second.sw_sync && tt::try_vec_grow(drop_sw_syncs, drop_sw_syncs.size() + 1u))
                    drop_sw_syncs.push_back(std::move(it->second.sw_sync));
                it = sm->erase(it);
                ext_imp_kmt_del_locked(si, imp_kmt, key);
                ext_sem_bloom.remove_locked(key.handle);
                if (had_sw) sw_sem_bloom.remove_locked(key.handle);
            } else ++it;
        }
        for (UINT &h : sem_kmts) {
            if (h && ext_transfer_kmt_locked(sm, si, h)) h = 0;
        }
        auto *fm = ext_fence_exports();
        auto *fi = ext_fence_imp_kmts();
        for (auto it = fm->begin(); it != fm->end(); ) {
            if (it->first.dev == dev) {
                ext_obj_key key = it->first;
                UINT imp_kmt = it->second.imp_kmt_handle;
                if (it->second.kmt_handle && tt::try_vec_grow(fence_kmts, fence_kmts.size() + 1u))
                    fence_kmts.push_back(it->second.kmt_handle);
                if (it->second.imp_fd_keep >= 0 && tt::try_vec_grow(drop_imp_fds, drop_imp_fds.size() + 1u))
                    drop_imp_fds.push_back(it->second.imp_fd_keep);
                if (it->second.nt_obj && tt::try_vec_grow(drop_nt_objs, drop_nt_objs.size() + 1u))
                    drop_nt_objs.push_back({ it->second.nt_obj, it->second.nt_obj_pinned });
                if (it->second.imp_nt_pin && tt::try_vec_grow(drop_imp_pins, drop_imp_pins.size() + 1u))
                    drop_imp_pins.push_back(it->second.imp_nt_pin);
                it = fm->erase(it);
                ext_imp_kmt_del_locked(fi, imp_kmt, key);
                ext_fence_bloom.remove_locked(key.handle);
            } else ++it;
        }
        for (UINT &h : fence_kmts) {
            if (h && ext_transfer_kmt_locked(fm, fi, h)) h = 0;
        }
    }
    for (int fd : drop_imp_fds) close(fd);
    for (const auto &p : drop_nt_objs) ext_drop_nt_obj(p.first, p.second);
    for (tt_object *o : drop_imp_pins) tt_object_handle_unpin(o);
    drop_kms.clear();
    drop_sw_syncs.clear();
    for (UINT h : mem_kmts) if (h) tt_kmt_release_vk_memory_kmt(h);
    for (UINT h : sem_kmts) if (h) tt_kmt_release_vk_semaphore_kmt(h);
    for (UINT h : fence_kmts) if (h) tt_kmt_release_vk_fence_kmt(h);
}

static bool ext_win32_dev_lookup(VkDevice dev, ext_win32_dev *out)
{
    if (!dev) return false;
    tt::SysvScopedLock l(vk_lock);
    for (const auto &d : *ext_win32_devs()) {
        if (d.dev == dev) { if (out) *out = d; return true; }
    }
    return false;
}

static size_t ext_pnext_node_size(VkStructureType t)
{
#ifdef __x86_64__
    int lo = 0, hi = TT_VK_NSTYPES - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (tt_vk_stype_sizes[mid].stype == (int32_t)t) return tt_vk_stype_sizes[mid].size;
        if (tt_vk_stype_sizes[mid].stype < (int32_t)t) lo = mid + 1; else hi = mid - 1;
    }
    return 0;
#else
    int s = vk32_lookup(t, NULL);
    return s >= 0 ? vk32_structs[s].hsize : 0;
#endif
}

static char *pnext_buf(std::deque<std::vector<char>> &bufs, size_t sz)
{
    if (!tt::try_deque_push_ok(bufs, sz)) return nullptr;
    bufs.emplace_back(sz);
    return bufs.back().data();
}
static char *pnext_buf(std::optional<std::deque<std::vector<char>>> &bufs, size_t sz)
{
    if (!vk_try_opt_deque_init(bufs)) return nullptr;
    return pnext_buf(*bufs, sz);
}
/* the clones of one frame's present (local_queue_present): on the stack, the heap only beyond it (H9P-3) */
struct pnext_room { alignas(8) char buf[512]; size_t used = 0; std::vector<std::vector<char>> more; };
static char *pnext_buf(pnext_room &r, size_t sz)
{
    size_t at = (r.used + 7) & ~(size_t)7;
    if (sz <= sizeof r.buf - at) { r.used = at + sz; return r.buf + at; }
    if (!tt::try_vec_grow(r.more, r.more.size() + 1) || !tt::try_alloc_probe(sz)) return nullptr;
    r.more.emplace_back(sz);   /* the vectors' data stay where they are when more grows */
    return r.more.back().data();
}
template <typename B> static bool ext_append_cloned_pnext(const VkBaseInStructure *s, B &bufs, const void ***tail)
{
    VkBaseInStructure hdr;
    if (!vk_read_val(s, &hdr)) return false;
    size_t sz = ext_pnext_node_size(hdr.sType);
    if (!sz) {
        TT_TRACE("vulkan: external pNext clone skipped unknown sType %d\n", (int)hdr.sType);
        return true;
    }
    if (!vk_can_read(s, sz)) return false;
    char *dst = pnext_buf(bufs, sz);
    if (!dst || !tt_peek_copy(dst, s, sz)) return false;
    const void *zero = NULL;
    memcpy(dst + offsetof(VkBaseInStructure, pNext), &zero, sizeof zero);
    **tail = dst;
    *tail = (const void **)(dst + offsetof(VkBaseInStructure, pNext));
    return true;
}

static bool ext_copy_win32_name(LPCWSTR src, std::u16string *out)
{
    out->clear();
    if (!src) return true;
    tt_probe_str_status st = tt_peek_cstr_u16(src, *out, SIZE_MAX, false);
    if (st == TT_PROBE_STR_OK) return true;
    out->clear();
    return st != TT_PROBE_STR_OOM;
}

static void ext_copy_sa(const void *sa, bool *inherit, std::vector<BYTE> *sd_raw)
{
    *inherit = false;
    sd_raw->clear();
    if (!sa) return;
    struct SA { DWORD len; const void *sd; BOOL inherit; } own;
    /* what cannot be read or is refused becomes an empty DACL (bug: the export had no descriptor, open to everyone) */
    if (!vk_read_val((const SA *)sa, &own)) own = { sizeof own, sa, FALSE };
    *inherit = own.inherit;
    tt_sa_build_sd_for_type(TT_OBJ_CUSTOM, TT_KMT_NT_KIND, &own, sd_raw);
}

static VkResult ext_image_format_props2_impl(PFN_vkGetPhysicalDeviceImageFormatProperties2 real_fn,
                                             VkPhysicalDevice pd, const VkPhysicalDeviceImageFormatInfo2 *info,
                                             VkImageFormatProperties2 *props)
{
    if (!real_fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
    VkPhysicalDeviceImageFormatInfo2 info_snap = {};
    VkImageFormatProperties2 props_snap = {};
    if (!info || !props || !vk_read_val(info, &info_snap) ||
        (info_snap.pNext && !vk_pnext_readable(info_snap.pNext)) ||
        !vk_can_write(props, sizeof *props) || !vk_read_val(props, &props_snap) ||
        (props_snap.pNext && !vk_pnext_writable(props_snap.pNext)))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    int last_mod = -1, idx = 0;
    bool reject_linux = false;
    VkExternalMemoryHandleTypeFlags req_win32_ht = 0;
    for (const VkBaseInStructure *s = (const VkBaseInStructure *)info_snap.pNext; s; idx++) {
        VkBaseInStructure hdr;
        if (!vk_read_val(s, &hdr)) return VK_ERROR_OUT_OF_HOST_MEMORY;
        if (hdr.sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO) {
            VkPhysicalDeviceExternalImageFormatInfo ext;
            if (!vk_read_val((const VkPhysicalDeviceExternalImageFormatInfo *)s, &ext)) return VK_ERROR_OUT_OF_HOST_MEMORY;
            if (ext.handleType & LINUX_MEM_HIDE_BITS) reject_linux = true;
            else if (ext.handleType & WIN32_MEM_ALL_BITS) { last_mod = idx; req_win32_ht = ext.handleType; }
        }
        s = hdr.pNext;
    }
    if (reject_linux) {
        for (VkBaseOutStructure *x = (VkBaseOutStructure *)props_snap.pNext; x;) {
            VkBaseOutStructure hdr;
            if (!vk_read_val(x, &hdr)) break;
            if (hdr.sType == VK_STRUCTURE_TYPE_EXTERNAL_IMAGE_FORMAT_PROPERTIES) {
                VkExternalMemoryProperties zero = {};
                tt_poke_copy(&((VkExternalImageFormatProperties *)x)->externalMemoryProperties, &zero, sizeof zero);
            }
            x = hdr.pNext;
        }
        return VK_ERROR_FORMAT_NOT_SUPPORTED;
    }
    VkResult r;
    if (last_mod < 0) {
        vk_nosuspend ns;
        r = real_fn(pd, &info_snap, props);
    } else {
        VkPhysicalDeviceImageFormatInfo2 c = info_snap;
        c.pNext = NULL;
        const void **tail = &c.pNext;
        const void *after_last = NULL;
        std::optional<std::deque<std::vector<char>>> bufs;
        std::optional<std::deque<VkPhysicalDeviceExternalImageFormatInfo>> ext_copies;
        int i = 0;
        for (const VkBaseInStructure *s = (const VkBaseInStructure *)info_snap.pNext; s && i <= last_mod; i++) {
            VkBaseInStructure hdr;
            if (!vk_read_val(s, &hdr)) return VK_ERROR_OUT_OF_HOST_MEMORY;
            if (i == last_mod) after_last = hdr.pNext;
            if (hdr.sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO) {
                VkPhysicalDeviceExternalImageFormatInfo ext;
                if (!vk_read_val((const VkPhysicalDeviceExternalImageFormatInfo *)s, &ext)) return VK_ERROR_OUT_OF_HOST_MEMORY;
                ext.pNext = NULL;
                if (ext.handleType & WIN32_MEM_ALL_BITS) ext.handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT;
                if (!vk_try_opt_deque_init(ext_copies) || !tt::try_deque_push_ok(*ext_copies)) return VK_ERROR_OUT_OF_HOST_MEMORY;
                ext_copies->push_back(ext);
                auto &e = ext_copies->back();
                *tail = &e; tail = &e.pNext;
            } else if (!ext_append_cloned_pnext(s, bufs, &tail)) {
                return VK_ERROR_OUT_OF_HOST_MEMORY;
            }
            s = hdr.pNext;
        }
        *tail = after_last;
        { vk_nosuspend ns; r = real_fn(pd, &c, props); }
    }
    if (r == VK_SUCCESS && props_snap.pNext) {
        for (VkBaseOutStructure *x = (VkBaseOutStructure *)props_snap.pNext; x;) {
            VkBaseOutStructure hdr;
            if (!vk_read_val(x, &hdr)) break;
            if (hdr.sType == VK_STRUCTURE_TYPE_EXTERNAL_IMAGE_FORMAT_PROPERTIES) {
                auto *dst = &((VkExternalImageFormatProperties *)x)->externalMemoryProperties;
                VkExternalMemoryProperties ep = {};
                if (vk_read_val(dst, &ep)) {
                    if (req_win32_ht) {
                        auto map_one = [&](VkExternalMemoryHandleTypeFlags f) {
                            bool had_fd = (f & VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT) != 0;
                            f &= ~LINUX_MEM_HIDE_BITS;
                            if (had_fd) f |= req_win32_ht;
                            return f;
                        };
                        ep.exportFromImportedHandleTypes = map_one(ep.exportFromImportedHandleTypes);
                        ep.compatibleHandleTypes = map_one(ep.compatibleHandleTypes);
                    } else {
                        ep.exportFromImportedHandleTypes = mem_types_to_win32(ep.exportFromImportedHandleTypes);
                        ep.compatibleHandleTypes = mem_types_to_win32(ep.compatibleHandleTypes);
                    }
                    tt_poke_copy(dst, &ep, sizeof ep);
                }
            }
            x = hdr.pNext;
        }
    }
    return r;
}

static VKT_WINAPI VkResult tt_vk_special_vkGetPhysicalDeviceImageFormatProperties2(
    VkPhysicalDevice pd, const VkPhysicalDeviceImageFormatInfo2 *info, VkImageFormatProperties2 *props)
{
    return ext_image_format_props2_impl(__atomic_load_n(&tt_real_vkGetPhysicalDeviceImageFormatProperties2, __ATOMIC_ACQUIRE), pd, info, props);
}
static VKT_WINAPI VkResult tt_vk_special_vkGetPhysicalDeviceImageFormatProperties2KHR(
    VkPhysicalDevice pd, const VkPhysicalDeviceImageFormatInfo2 *info, VkImageFormatProperties2 *props)
{
    return ext_image_format_props2_impl(__atomic_load_n(&tt_real_vkGetPhysicalDeviceImageFormatProperties2KHR, __ATOMIC_ACQUIRE), pd, info, props);
}

static void ext_buffer_props_impl(PFN_vkGetPhysicalDeviceExternalBufferProperties real_fn,
                                  VkPhysicalDevice pd, const VkPhysicalDeviceExternalBufferInfo *info,
                                  VkExternalBufferProperties *props)
{
    VkPhysicalDeviceExternalBufferInfo c = {};
    VkExternalBufferProperties p_in = {};
    if (!real_fn || !info || !props || !vk_read_val(info, &c) ||
        (c.pNext && !vk_pnext_readable(c.pNext)) ||
        !vk_can_write(props, sizeof *props) || !vk_read_val(props, &p_in) ||
        (p_in.pNext && !vk_pnext_writable(p_in.pNext)))
        return;
    if (c.handleType & LINUX_MEM_HIDE_BITS) {
        VkExternalMemoryProperties zero = {};
        tt_poke_copy(&props->externalMemoryProperties, &zero, sizeof zero);
        return;
    }
    if (c.handleType & WIN32_MEM_ALL_BITS) c.handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT;
    { vk_nosuspend ns; real_fn(pd, &c, props); }
    VkExternalMemoryProperties ep = {};
    if (vk_read_val(&props->externalMemoryProperties, &ep)) {
        ep.exportFromImportedHandleTypes = mem_types_to_win32(ep.exportFromImportedHandleTypes);
        ep.compatibleHandleTypes = mem_types_to_win32(ep.compatibleHandleTypes);
        tt_poke_copy(&props->externalMemoryProperties, &ep, sizeof ep);
    }
}
static VKT_WINAPI void tt_vk_special_vkGetPhysicalDeviceExternalBufferProperties(
    VkPhysicalDevice pd, const VkPhysicalDeviceExternalBufferInfo *info, VkExternalBufferProperties *props)
{
    ext_buffer_props_impl(__atomic_load_n(&tt_real_vkGetPhysicalDeviceExternalBufferProperties, __ATOMIC_ACQUIRE), pd, info, props);
}
static VKT_WINAPI void tt_vk_special_vkGetPhysicalDeviceExternalBufferPropertiesKHR(
    VkPhysicalDevice pd, const VkPhysicalDeviceExternalBufferInfo *info, VkExternalBufferProperties *props)
{
    ext_buffer_props_impl(__atomic_load_n(&tt_real_vkGetPhysicalDeviceExternalBufferPropertiesKHR, __ATOMIC_ACQUIRE), pd, info, props);
}

static void ext_semaphore_props_impl(PFN_vkGetPhysicalDeviceExternalSemaphoreProperties real_fn,
                                     VkPhysicalDevice pd, const VkPhysicalDeviceExternalSemaphoreInfo *info,
                                     VkExternalSemaphoreProperties *props)
{
    VkPhysicalDeviceExternalSemaphoreInfo c = {};
    VkExternalSemaphoreProperties p_in = {};
    if (!real_fn || !info || !props || !vk_read_val(info, &c) ||
        (c.pNext && !vk_pnext_readable(c.pNext)) ||
        !vk_can_write(props, sizeof *props) || !vk_read_val(props, &p_in) ||
        (p_in.pNext && !vk_pnext_writable(p_in.pNext)))
        return;
    if (c.handleType & LINUX_SEM_HIDE_BITS) {
        p_in.exportFromImportedHandleTypes = 0;
        p_in.compatibleHandleTypes = 0;
        p_in.externalSemaphoreFeatures = 0;
        tt_poke_copy(props, &p_in, sizeof p_in);
        return;
    }
    VkExternalSemaphoreHandleTypeFlags req_win32_ht = (c.handleType & WIN32_SEM_ALL_BITS);
    if (req_win32_ht) c.handleType = VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_FD_BIT;
    { vk_nosuspend ns; real_fn(pd, &c, props); }
    VkExternalSemaphoreProperties out_p = {};
    if (!vk_read_val(props, &out_p)) return;
    if (req_win32_ht) {
        if (out_p.externalSemaphoreFeatures == 0) {
            /* Software ICDs (e.g. lavapipe) expose VK_KHR_external_semaphore_fd without OPAQUE_FD_BIT;
             * Titania backs those Win32 semaphore handles via KMT sync objects so DXVK/D3D11/Vulkan work. */
            out_p.externalSemaphoreFeatures = VK_EXTERNAL_SEMAPHORE_FEATURE_EXPORTABLE_BIT |
                                              VK_EXTERNAL_SEMAPHORE_FEATURE_IMPORTABLE_BIT;
            out_p.exportFromImportedHandleTypes = req_win32_ht;
            out_p.compatibleHandleTypes = req_win32_ht;
        } else {
            auto map_one = [&](VkExternalSemaphoreHandleTypeFlags f) {
                bool had_fd = (f & VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_FD_BIT) != 0;
                f &= ~LINUX_SEM_HIDE_BITS;
                if (had_fd) f |= req_win32_ht;
                return f;
            };
            out_p.exportFromImportedHandleTypes = map_one(out_p.exportFromImportedHandleTypes);
            out_p.compatibleHandleTypes = map_one(out_p.compatibleHandleTypes);
        }
    } else {
        out_p.exportFromImportedHandleTypes = sem_types_to_win32(out_p.exportFromImportedHandleTypes);
        out_p.compatibleHandleTypes = sem_types_to_win32(out_p.compatibleHandleTypes);
    }
    tt_poke_copy(props, &out_p, sizeof out_p);
}
static VKT_WINAPI void tt_vk_special_vkGetPhysicalDeviceExternalSemaphoreProperties(
    VkPhysicalDevice pd, const VkPhysicalDeviceExternalSemaphoreInfo *info, VkExternalSemaphoreProperties *props)
{
    ext_semaphore_props_impl(__atomic_load_n(&tt_real_vkGetPhysicalDeviceExternalSemaphoreProperties, __ATOMIC_ACQUIRE), pd, info, props);
}
static VKT_WINAPI void tt_vk_special_vkGetPhysicalDeviceExternalSemaphorePropertiesKHR(
    VkPhysicalDevice pd, const VkPhysicalDeviceExternalSemaphoreInfo *info, VkExternalSemaphoreProperties *props)
{
    ext_semaphore_props_impl(__atomic_load_n(&tt_real_vkGetPhysicalDeviceExternalSemaphorePropertiesKHR, __ATOMIC_ACQUIRE), pd, info, props);
}

static void ext_fence_props_impl(PFN_vkGetPhysicalDeviceExternalFenceProperties real_fn,
                                 VkPhysicalDevice pd, const VkPhysicalDeviceExternalFenceInfo *info,
                                 VkExternalFenceProperties *props)
{
    VkPhysicalDeviceExternalFenceInfo c = {};
    VkExternalFenceProperties p_in = {};
    if (!real_fn || !info || !props || !vk_read_val(info, &c) ||
        (c.pNext && !vk_pnext_readable(c.pNext)) ||
        !vk_can_write(props, sizeof *props) || !vk_read_val(props, &p_in) ||
        (p_in.pNext && !vk_pnext_writable(p_in.pNext)))
        return;
    if (c.handleType & LINUX_FENCE_HIDE_BITS) {
        p_in.exportFromImportedHandleTypes = 0;
        p_in.compatibleHandleTypes = 0;
        p_in.externalFenceFeatures = 0;
        tt_poke_copy(props, &p_in, sizeof p_in);
        return;
    }
    if (c.handleType & WIN32_FENCE_ALL_BITS) c.handleType = VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_FD_BIT;
    { vk_nosuspend ns; real_fn(pd, &c, props); }
    VkExternalFenceProperties out_p = {};
    if (vk_read_val(props, &out_p)) {
        out_p.exportFromImportedHandleTypes = fence_types_to_win32(out_p.exportFromImportedHandleTypes);
        out_p.compatibleHandleTypes = fence_types_to_win32(out_p.compatibleHandleTypes);
        tt_poke_copy(props, &out_p, sizeof out_p);
    }
}
static VKT_WINAPI void tt_vk_special_vkGetPhysicalDeviceExternalFenceProperties(
    VkPhysicalDevice pd, const VkPhysicalDeviceExternalFenceInfo *info, VkExternalFenceProperties *props)
{
    ext_fence_props_impl(__atomic_load_n(&tt_real_vkGetPhysicalDeviceExternalFenceProperties, __ATOMIC_ACQUIRE), pd, info, props);
}
static VKT_WINAPI void tt_vk_special_vkGetPhysicalDeviceExternalFencePropertiesKHR(
    VkPhysicalDevice pd, const VkPhysicalDeviceExternalFenceInfo *info, VkExternalFenceProperties *props)
{
    ext_fence_props_impl(__atomic_load_n(&tt_real_vkGetPhysicalDeviceExternalFencePropertiesKHR, __ATOMIC_ACQUIRE), pd, info, props);
}

static VKT_WINAPI TT_NOSP VkResult tt_vk_special_vkGetPhysicalDeviceExternalImageFormatPropertiesNV(
    VkPhysicalDevice pd, VkFormat format, VkImageType type, VkImageTiling tiling,
    VkImageUsageFlags usage, VkImageCreateFlags flags, VkExternalMemoryHandleTypeFlagsNV externalHandleType,
    VkExternalImageFormatPropertiesNV *props)
{
    if (!props) return VK_ERROR_FORMAT_NOT_SUPPORTED;
    if (!vk_can_write(props, sizeof *props)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    VkExternalImageFormatPropertiesNV local_props = {};
    if (externalHandleType == 0) {
        PFN_vkGetPhysicalDeviceImageFormatProperties fn = __atomic_load_n(&tt_real_vkGetPhysicalDeviceImageFormatProperties, __ATOMIC_ACQUIRE);
        if (!fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
        VkResult r;
        { vk_nosuspend ns; r = fn(pd, format, type, tiling, usage, flags, &local_props.imageFormatProperties); }
        if (!tt_poke_copy(props, &local_props, sizeof local_props)) return VK_ERROR_OUT_OF_HOST_MEMORY;
        return r;
    }
    if (!ext_single_bit_in((uint32_t)externalHandleType, (uint32_t)NV_MEM_ALL_BITS)) {
        tt_poke_copy(props, &local_props, sizeof local_props);
        return VK_ERROR_FORMAT_NOT_SUPPORTED;
    }

    PFN_vkGetPhysicalDeviceImageFormatProperties2 fn2 = __atomic_load_n(&tt_real_vkGetPhysicalDeviceImageFormatProperties2, __ATOMIC_ACQUIRE);
    if (!fn2) fn2 = __atomic_load_n(&tt_real_vkGetPhysicalDeviceImageFormatProperties2KHR, __ATOMIC_ACQUIRE);
    if (!fn2) {
        tt_poke_copy(props, &local_props, sizeof local_props);
        return VK_ERROR_EXTENSION_NOT_PRESENT;
    }

    VkPhysicalDeviceExternalImageFormatInfo efi = {
        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO, NULL,
        VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT
    };
    VkPhysicalDeviceImageFormatInfo2 ifi = {
        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_FORMAT_INFO_2, &efi,
        format, type, tiling, usage, flags
    };
    VkExternalImageFormatProperties efp = { VK_STRUCTURE_TYPE_EXTERNAL_IMAGE_FORMAT_PROPERTIES, NULL, {} };
    VkImageFormatProperties2 ifp = { VK_STRUCTURE_TYPE_IMAGE_FORMAT_PROPERTIES_2, &efp, {} };
    VkResult r;
    { vk_nosuspend ns; r = fn2(pd, &ifi, &ifp); }
    if (r != VK_SUCCESS) {
        tt_poke_copy(props, &local_props, sizeof local_props);
        return r;
    }

    local_props.imageFormatProperties = ifp.imageFormatProperties;
    VkExternalMemoryFeatureFlags f = efp.externalMemoryProperties.externalMemoryFeatures;
    VkExternalMemoryFeatureFlagsNV nvf = 0;
    if (f & VK_EXTERNAL_MEMORY_FEATURE_DEDICATED_ONLY_BIT) nvf |= VK_EXTERNAL_MEMORY_FEATURE_DEDICATED_ONLY_BIT_NV;
    if (f & VK_EXTERNAL_MEMORY_FEATURE_EXPORTABLE_BIT) nvf |= VK_EXTERNAL_MEMORY_FEATURE_EXPORTABLE_BIT_NV;
    if (f & VK_EXTERNAL_MEMORY_FEATURE_IMPORTABLE_BIT) nvf |= VK_EXTERNAL_MEMORY_FEATURE_IMPORTABLE_BIT_NV;
    local_props.externalMemoryFeatures = nvf;
    if (efp.externalMemoryProperties.exportFromImportedHandleTypes & VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT)
        local_props.exportFromImportedHandleTypes = NV_MEM_ALL_BITS;
    if (efp.externalMemoryProperties.compatibleHandleTypes & VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT)
        local_props.compatibleHandleTypes = NV_MEM_ALL_BITS;
    return tt_poke_copy(props, &local_props, sizeof local_props) ? VK_SUCCESS : VK_ERROR_OUT_OF_HOST_MEMORY;
}

static VKT_WINAPI VkResult tt_vk_special_vkCreateImage(VkDevice dev, const VkImageCreateInfo *ci, const VkAllocationCallbacks *a, VkImage *out)
{
    (void)a;
    PFN_vkCreateImage real_fn = __atomic_load_n(&tt_real_vkCreateImage, __ATOMIC_ACQUIRE);
    if (!out || !vk_can_write(out, sizeof *out)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    auto zero_out = [&]() { VkImage nil = VK_NULL_HANDLE; tt_poke_copy(out, &nil, sizeof nil); };
    VkImageCreateInfo ci_snap;
    if (!ci || !vk_read_val(ci, &ci_snap)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
    if (ci_snap.sharingMode == VK_SHARING_MODE_CONCURRENT &&
        !vk_can_read_array(ci_snap.pQueueFamilyIndices, ci_snap.queueFamilyIndexCount)) {
        zero_out();
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    auto finish = [&](VkResult r, VkImage local_h) -> VkResult {
        if (__builtin_expect(r != VK_SUCCESS, 0)) { zero_out(); return r; }
        bool added_mp = false;
        if (__builtin_expect(local_h && vk_format_plane_count(ci_snap.format) > 1, 0)) {
            if (!multiplanar_image_add(dev, local_h, vk_format_plane_count(ci_snap.format))) {
                if (auto dfn = __atomic_load_n(&tt_real_vkDestroyImage, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; dfn(dev, local_h, NULL); }
                zero_out();
                return VK_ERROR_OUT_OF_HOST_MEMORY;
            }
            added_mp = true;
        }
        if (!tt_poke_copy(out, &local_h, sizeof local_h)) {
            if (added_mp) multiplanar_image_erase(dev, local_h);
            if (auto dfn = __atomic_load_n(&tt_real_vkDestroyImage, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; dfn(dev, local_h, NULL); }
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        return r;
    };
    if (__builtin_expect(!ci_snap.pNext, 1)) {
        VkImage local_h = VK_NULL_HANDLE;
        VkResult r;
        { vk_nosuspend ns; r = real_fn(dev, &ci_snap, NULL, &local_h); }
        return finish(r, local_h);
    }
    if (!vk_pnext_readable(ci_snap.pNext)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
    int last_mod = -1, idx = 0;
    for (const VkBaseInStructure *s = (const VkBaseInStructure *)ci_snap.pNext; s; idx++) {
        VkBaseInStructure hdr;
        if (!vk_read_val(s, &hdr)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
        if (hdr.sType == VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO) {
            VkExternalMemoryImageCreateInfo em;
            if (!vk_read_val((const VkExternalMemoryImageCreateInfo *)s, &em)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            if (em.handleTypes & WIN32_MEM_ALL_BITS) last_mod = idx;
        } else if (hdr.sType == VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO_NV) {
            last_mod = idx;
        } else if (hdr.sType == VK_STRUCTURE_TYPE_IMAGE_FORMAT_LIST_CREATE_INFO) {
            VkImageFormatListCreateInfo fl;
            if (!vk_read_val((const VkImageFormatListCreateInfo *)s, &fl) ||
                !vk_can_read_array(fl.pViewFormats, fl.viewFormatCount)) {
                zero_out();
                return VK_ERROR_OUT_OF_HOST_MEMORY;
            }
        }
        s = hdr.pNext;
    }
    if (last_mod < 0) {
        VkImage local_h = VK_NULL_HANDLE;
        VkResult r;
        { vk_nosuspend ns; r = real_fn(dev, &ci_snap, NULL, &local_h); }
        return finish(r, local_h);
    }
    VkImageCreateInfo c = ci_snap;
    c.pNext = NULL;
    const void **tail = &c.pNext;
    const void *after_last = NULL;
    std::optional<std::deque<std::vector<char>>> bufs;
    std::optional<std::deque<VkExternalMemoryImageCreateInfo>> ext_copies;
    int i = 0;
    for (const VkBaseInStructure *s = (const VkBaseInStructure *)ci_snap.pNext; s && i <= last_mod; i++) {
        VkBaseInStructure hdr;
        if (!vk_read_val(s, &hdr)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
        if (i == last_mod) after_last = hdr.pNext;
        if (hdr.sType == VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO) {
            VkExternalMemoryImageCreateInfo e;
            if (!vk_read_val((const VkExternalMemoryImageCreateInfo *)s, &e)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            e.pNext = NULL;
            e.handleTypes = mem_types_to_host(e.handleTypes);
            if (!vk_try_opt_deque_init(ext_copies) || !tt::try_deque_push_ok(*ext_copies)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            ext_copies->push_back(e);
            auto &stored = ext_copies->back();
            *tail = &stored; tail = &stored.pNext;
        } else if (hdr.sType == VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO_NV) {
            VkExternalMemoryImageCreateInfoNV nv;
            if (!vk_read_val((const VkExternalMemoryImageCreateInfoNV *)s, &nv)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            VkExternalMemoryImageCreateInfo e = {
                VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO, NULL,
                (nv.handleTypes & NV_MEM_ALL_BITS) ? (VkExternalMemoryHandleTypeFlags)VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT : 0u
            };
            if (!vk_try_opt_deque_init(ext_copies) || !tt::try_deque_push_ok(*ext_copies)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            ext_copies->push_back(e);
            auto &stored = ext_copies->back();
            *tail = &stored; tail = &stored.pNext;
        } else if (!ext_append_cloned_pnext(s, bufs, &tail)) {
            zero_out();
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        s = hdr.pNext;
    }
    *tail = after_last;
    VkImage local_h = VK_NULL_HANDLE;
    VkResult r;
    { vk_nosuspend ns; r = real_fn(dev, &c, NULL, &local_h); }
    return finish(r, local_h);
}

static VKT_WINAPI VkResult tt_vk_special_vkCreateBuffer(VkDevice dev, const VkBufferCreateInfo *ci, const VkAllocationCallbacks *a, VkBuffer *out)
{
    (void)a;
    PFN_vkCreateBuffer real_fn = __atomic_load_n(&tt_real_vkCreateBuffer, __ATOMIC_ACQUIRE);
    if (!out || !vk_can_write(out, sizeof *out)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    auto zero_out = [&]() { VkBuffer nil = VK_NULL_HANDLE; tt_poke_copy(out, &nil, sizeof nil); };
    VkBufferCreateInfo ci_snap;
    if (!ci || !vk_read_val(ci, &ci_snap)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
    if (ci_snap.sharingMode == VK_SHARING_MODE_CONCURRENT &&
        !vk_can_read_array(ci_snap.pQueueFamilyIndices, ci_snap.queueFamilyIndexCount)) {
        zero_out();
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    auto finish = [&](VkResult r, VkBuffer local_h) -> VkResult {
        if (__builtin_expect(r != VK_SUCCESS, 0)) { zero_out(); return r; }
        if (!tt_poke_copy(out, &local_h, sizeof local_h)) {
            if (auto dfn = __atomic_load_n(&tt_real_vkDestroyBuffer, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; dfn(dev, local_h, NULL); }
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        return r;
    };
    if (__builtin_expect(!ci_snap.pNext, 1)) {
        VkBuffer local_h = VK_NULL_HANDLE;
        VkResult r;
        { vk_nosuspend ns; r = real_fn(dev, &ci_snap, NULL, &local_h); }
        return finish(r, local_h);
    }
    if (!vk_pnext_readable(ci_snap.pNext)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
    int last_mod = -1, idx = 0;
    for (const VkBaseInStructure *s = (const VkBaseInStructure *)ci_snap.pNext; s; idx++) {
        VkBaseInStructure hdr;
        if (!vk_read_val(s, &hdr)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
        if (hdr.sType == VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO) {
            VkExternalMemoryBufferCreateInfo em;
            if (!vk_read_val((const VkExternalMemoryBufferCreateInfo *)s, &em)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            if (em.handleTypes & WIN32_MEM_ALL_BITS) last_mod = idx;
        }
        s = hdr.pNext;
    }
    if (last_mod < 0) {
        VkBuffer local_h = VK_NULL_HANDLE;
        VkResult r;
        { vk_nosuspend ns; r = real_fn(dev, &ci_snap, NULL, &local_h); }
        return finish(r, local_h);
    }
    VkBufferCreateInfo c = ci_snap;
    c.pNext = NULL;
    const void **tail = &c.pNext;
    const void *after_last = NULL;
    std::optional<std::deque<std::vector<char>>> bufs;
    std::optional<std::deque<VkExternalMemoryBufferCreateInfo>> ext_copies;
    int i = 0;
    for (const VkBaseInStructure *s = (const VkBaseInStructure *)ci_snap.pNext; s && i <= last_mod; i++) {
        VkBaseInStructure hdr;
        if (!vk_read_val(s, &hdr)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
        if (i == last_mod) after_last = hdr.pNext;
        if (hdr.sType == VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO) {
            VkExternalMemoryBufferCreateInfo e;
            if (!vk_read_val((const VkExternalMemoryBufferCreateInfo *)s, &e)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            e.pNext = NULL;
            e.handleTypes = mem_types_to_host(e.handleTypes);
            if (!vk_try_opt_deque_init(ext_copies) || !tt::try_deque_push_ok(*ext_copies)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            ext_copies->push_back(e);
            auto &stored = ext_copies->back();
            *tail = &stored; tail = &stored.pNext;
        } else if (!ext_append_cloned_pnext(s, bufs, &tail)) {
            zero_out();
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        s = hdr.pNext;
    }
    *tail = after_last;
    VkBuffer local_h = VK_NULL_HANDLE;
    VkResult r;
    { vk_nosuspend ns; r = real_fn(dev, &c, NULL, &local_h); }
    return finish(r, local_h);
}

static VKT_WINAPI VkResult tt_vk_special_vkAllocateMemory(VkDevice dev, const VkMemoryAllocateInfo *ai, const VkAllocationCallbacks *a, VkDeviceMemory *out)
{
    (void)a;
    PFN_vkAllocateMemory real_fn = __atomic_load_n(&tt_real_vkAllocateMemory, __ATOMIC_ACQUIRE);
    if (!out || !vk_can_write(out, sizeof *out)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    auto zero_out = [&]() { VkDeviceMemory nil = VK_NULL_HANDLE; tt_poke_copy(out, &nil, sizeof nil); };
    VkMemoryAllocateInfo ai_snap;
    if (!ai || !vk_read_val(ai, &ai_snap)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
    if (__builtin_expect(!ai_snap.pNext, 1)) {
        VkDeviceMemory local_h = VK_NULL_HANDLE;
        VkResult r;
        { vk_nosuspend ns; r = real_fn(dev, &ai_snap, NULL, &local_h); }
        if (__builtin_expect(r != VK_SUCCESS, 0)) { zero_out(); return r; }
        if (!tt_poke_copy(out, &local_h, sizeof local_h)) {
            if (auto dfn = __atomic_load_n(&tt_real_vkFreeMemory, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; dfn(dev, local_h, NULL); }
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        return r;
    }
    if (!vk_pnext_readable(ai_snap.pNext)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
    int last_mod = -1, idx = 0;
    for (const VkBaseInStructure *s = (const VkBaseInStructure *)ai_snap.pNext; s; idx++) {
        VkBaseInStructure hdr;
        if (!vk_read_val(s, &hdr)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
        if (hdr.sType == VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO) {
            VkExportMemoryAllocateInfo em;
            if (!vk_read_val((const VkExportMemoryAllocateInfo *)s, &em)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            if (em.handleTypes & WIN32_MEM_ALL_BITS) last_mod = idx;
        } else if (hdr.sType == VK_STRUCTURE_TYPE_EXPORT_MEMORY_WIN32_HANDLE_INFO_KHR ||
                   hdr.sType == VK_STRUCTURE_TYPE_IMPORT_MEMORY_WIN32_HANDLE_INFO_KHR ||
                   hdr.sType == VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO_NV ||
                   hdr.sType == VK_STRUCTURE_TYPE_EXPORT_MEMORY_WIN32_HANDLE_INFO_NV ||
                   hdr.sType == VK_STRUCTURE_TYPE_IMPORT_MEMORY_WIN32_HANDLE_INFO_NV) {
            last_mod = idx;
        }
        s = hdr.pNext;
    }
    if (last_mod < 0) {
        VkDeviceMemory local_h = VK_NULL_HANDLE;
        VkResult r;
        { vk_nosuspend ns; r = real_fn(dev, &ai_snap, NULL, &local_h); }
        if (__builtin_expect(r != VK_SUCCESS, 0)) { zero_out(); return r; }
        if (!tt_poke_copy(out, &local_h, sizeof local_h)) {
            if (auto dfn = __atomic_load_n(&tt_real_vkFreeMemory, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; dfn(dev, local_h, NULL); }
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        return r;
    }

    VkMemoryAllocateInfo c = ai_snap;
    c.pNext = NULL;
    const void **tail = &c.pNext;
    const void *after_last = NULL;
    std::optional<std::deque<std::vector<char>>> bufs;
    std::optional<std::deque<VkExportMemoryAllocateInfo>> exp_copies;
    VkImportMemoryFdInfoKHR imp_fd = {};
    int import_fd = -1;
    bool track_mem = false;
    ext_export_meta meta = {};
    std::shared_ptr<kmt_mutex_obj> imported_km;
    auto cleanup_imp = [&]() {
        if (import_fd >= 0) { close(import_fd); import_fd = -1; }
        if (meta.imp_fd_keep >= 0) { close(meta.imp_fd_keep); meta.imp_fd_keep = -1; }
        if (meta.imp_nt_pin) { tt_object_handle_unpin(meta.imp_nt_pin); meta.imp_nt_pin = nullptr; }
    };

    int i = 0;
    for (const VkBaseInStructure *s = (const VkBaseInStructure *)ai_snap.pNext; s && i <= last_mod; i++) {
        VkBaseInStructure hdr;
        if (!vk_read_val(s, &hdr)) { cleanup_imp(); zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
        if (i == last_mod) after_last = hdr.pNext;
        if (hdr.sType == VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO) {
            VkExportMemoryAllocateInfo e;
            if (!vk_read_val((const VkExportMemoryAllocateInfo *)s, &e)) { cleanup_imp(); zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            e.pNext = NULL;
            uint32_t orig_ht = (uint32_t)e.handleTypes;
            if (orig_ht & WIN32_MEM_ALL_BITS) {
                track_mem = true;
                meta.export_types |= (orig_ht & WIN32_MEM_ALL_BITS);
            }
            e.handleTypes = mem_types_to_host(e.handleTypes);
            if (!vk_try_opt_deque_init(exp_copies) || !tt::try_deque_push_ok(*exp_copies)) { cleanup_imp(); zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            exp_copies->push_back(e);
            auto &stored = exp_copies->back();
            *tail = &stored; tail = &stored.pNext;
        } else if (hdr.sType == VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO_NV) {
            VkExportMemoryAllocateInfoNV nv;
            if (!vk_read_val((const VkExportMemoryAllocateInfoNV *)s, &nv)) { cleanup_imp(); zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            uint32_t orig_ht = (uint32_t)nv.handleTypes;
            bool has_nv = (orig_ht & NV_MEM_ALL_BITS) != 0;
            if (has_nv) {
                track_mem = true;
                meta.nv_export_types |= (orig_ht & NV_MEM_ALL_BITS);
            }
            VkExportMemoryAllocateInfo e = {
                VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, NULL,
                has_nv ? (VkExternalMemoryHandleTypeFlags)VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT : 0u
            };
            if (!vk_try_opt_deque_init(exp_copies) || !tt::try_deque_push_ok(*exp_copies)) { cleanup_imp(); zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            exp_copies->push_back(e);
            auto &stored = exp_copies->back();
            *tail = &stored; tail = &stored.pNext;
        } else if (hdr.sType == VK_STRUCTURE_TYPE_EXPORT_MEMORY_WIN32_HANDLE_INFO_KHR) {
            VkExportMemoryWin32HandleInfoKHR_ ew;
            if (!vk_read_val((const VkExportMemoryWin32HandleInfoKHR_ *)s, &ew)) { cleanup_imp(); zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            track_mem = true;
            if (!ext_copy_win32_name(ew.name, &meta.name)) { cleanup_imp(); zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            meta.access = ew.dwAccess;
            ext_copy_sa(ew.pAttributes, &meta.inherit, &meta.sd_raw);
            /* stripped from host pNext chain */
        } else if (hdr.sType == VK_STRUCTURE_TYPE_EXPORT_MEMORY_WIN32_HANDLE_INFO_NV) {
            VkExportMemoryWin32HandleInfoNV_ ew;
            if (!vk_read_val((const VkExportMemoryWin32HandleInfoNV_ *)s, &ew)) { cleanup_imp(); zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            track_mem = true;
            meta.access = ew.dwAccess;
            ext_copy_sa(ew.pAttributes, &meta.inherit, &meta.sd_raw);
            /* stripped from host pNext chain */
        } else if (hdr.sType == VK_STRUCTURE_TYPE_IMPORT_MEMORY_WIN32_HANDLE_INFO_KHR) {
            VkImportMemoryWin32HandleInfoKHR_ iw;
            if (!vk_read_val((const VkImportMemoryWin32HandleInfoKHR_ *)s, &iw)) { cleanup_imp(); zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            uint32_t ht = (uint32_t)iw.handleType;
            bool is_nt = ext_single_bit_in(ht, WIN32_MEM_NT_BITS);
            bool is_kmt = ext_single_bit_in(ht, WIN32_MEM_KMT_BITS);
            if ((!is_nt && !is_kmt) || import_fd >= 0) {
                cleanup_imp(); zero_out();
                return VK_ERROR_INVALID_EXTERNAL_HANDLE;
            }
            import_fd = tt_kmt_dup_vk_memory_fd(iw.handle, iw.name, is_nt, &imported_km, is_nt ? &meta.imp_nt_pin : nullptr);
            if (import_fd < 0) { cleanup_imp(); zero_out(); return VK_ERROR_INVALID_EXTERNAL_HANDLE; }
            meta.imp_export_types |= ht;
            if (is_kmt) {
                meta.imp_kmt_handle = (UINT)(uintptr_t)iw.handle;
                meta.imp_fd_keep = fcntl(import_fd, F_DUPFD_CLOEXEC, 0);
            }
            track_mem = true;
            imp_fd = { VK_STRUCTURE_TYPE_IMPORT_MEMORY_FD_INFO_KHR, NULL, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT, import_fd };
            *tail = &imp_fd; tail = &imp_fd.pNext;
        } else if (hdr.sType == VK_STRUCTURE_TYPE_IMPORT_MEMORY_WIN32_HANDLE_INFO_NV) {
            VkImportMemoryWin32HandleInfoNV_ iw;
            if (!vk_read_val((const VkImportMemoryWin32HandleInfoNV_ *)s, &iw)) { cleanup_imp(); zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            uint32_t ht = (uint32_t)iw.handleType;
            if (ht == 0) { s = hdr.pNext; continue; } /* per VK_NV_external_memory_win32 spec: handleType == 0 is ignored */
            bool is_nt = ext_single_bit_in(ht, NV_MEM_NT_BITS);
            bool is_kmt = ext_single_bit_in(ht, NV_MEM_KMT_BITS);
            if ((!is_nt && !is_kmt) || !iw.handle || import_fd >= 0) {
                cleanup_imp(); zero_out();
                return VK_ERROR_INVALID_EXTERNAL_HANDLE;
            }
            import_fd = tt_kmt_dup_vk_memory_fd(iw.handle, NULL, is_nt, &imported_km, is_nt ? &meta.imp_nt_pin : nullptr);
            if (import_fd < 0) { cleanup_imp(); zero_out(); return VK_ERROR_INVALID_EXTERNAL_HANDLE; }
            meta.imp_nv_export_types |= ht;
            if (is_kmt) {
                meta.imp_kmt_handle = (UINT)(uintptr_t)iw.handle;
                meta.imp_fd_keep = fcntl(import_fd, F_DUPFD_CLOEXEC, 0);
            }
            track_mem = true;
            imp_fd = { VK_STRUCTURE_TYPE_IMPORT_MEMORY_FD_INFO_KHR, NULL, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT, import_fd };
            *tail = &imp_fd; tail = &imp_fd.pNext;
        } else if (!ext_append_cloned_pnext(s, bufs, &tail)) {
            cleanup_imp(); zero_out();
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        s = hdr.pNext;
    }
    *tail = after_last;

    VkDeviceMemory mem_h = VK_NULL_HANDLE;
    VkResult r;
    { vk_nosuspend ns; r = real_fn(dev, &c, NULL, &mem_h); }
    if (r != VK_SUCCESS) {
        cleanup_imp(); zero_out();
        return r;
    }
    /* On VK_SUCCESS, Vulkan takes ownership of import_fd. */
    if (!tt_poke_copy(out, &mem_h, sizeof mem_h)) {
        if (meta.imp_fd_keep >= 0) { close(meta.imp_fd_keep); meta.imp_fd_keep = -1; }
        if (meta.imp_nt_pin) { tt_object_handle_unpin(meta.imp_nt_pin); meta.imp_nt_pin = nullptr; }
        if (auto dfn = __atomic_load_n(&tt_real_vkFreeMemory, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; dfn(dev, mem_h, NULL); }
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    if (track_mem && mem_h != VK_NULL_HANDLE) {
        if (imported_km) {
            meta.keyed_mutex = std::move(imported_km);
        } else {
            ext_win32_dev d = {};
            bool want_km = ((meta.export_types & WIN32_MEM_D3D11_BITS) != 0) ||
                           ((meta.nv_export_types & NV_MEM_D3D11_BITS) != 0) ||
                           (ext_win32_dev_lookup(dev, &d) && d.ext_keyed_mutex &&
                            (((meta.export_types & ~WIN32_MEM_D3D12_BITS) != 0) || meta.nv_export_types != 0));
            if (want_km) meta.keyed_mutex = tt_kmt_create_vk_keyed_mutex(0);
        }
        bool tracked = false;
        {
            tt::SysvScopedLock l(vk_lock);
            auto *m = ext_mem_exports();
            ext_obj_key key{ dev, (uint64_t)mem_h };
            auto it = m->find(key);
            if (it == m->end()) {
                if (tt::try_hash_insert_probe(*m)) {
                    it = m->emplace(key, ext_export_meta{}).first;
                    ext_mem_bloom.add_locked(key.handle);
                    tracked = true;
                }
            } else {
                ext_imp_kmt_del_locked(ext_mem_imp_kmts(), it->second.imp_kmt_handle, key);
                tracked = true;
            }
            if (tracked) {
                it->second = std::move(meta);
                ext_imp_kmt_add_locked(ext_mem_imp_kmts(), it->second.imp_kmt_handle, key);
            }
        }
        if (!tracked) {
            if (meta.imp_fd_keep >= 0) { close(meta.imp_fd_keep); meta.imp_fd_keep = -1; }
            if (meta.imp_nt_pin) { tt_object_handle_unpin(meta.imp_nt_pin); meta.imp_nt_pin = nullptr; }
            if (auto dfn = __atomic_load_n(&tt_real_vkFreeMemory, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; dfn(dev, mem_h, NULL); }
            zero_out();
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
    } else {
        if (meta.imp_fd_keep >= 0) { close(meta.imp_fd_keep); meta.imp_fd_keep = -1; }
        if (meta.imp_nt_pin) { tt_object_handle_unpin(meta.imp_nt_pin); meta.imp_nt_pin = nullptr; }
    }
    return r;
}

static VKT_WINAPI void tt_vk_special_vkFreeMemory(VkDevice dev, VkDeviceMemory mem, const VkAllocationCallbacks *a)
{
    (void)a;
    UINT kmt_h = 0;
    int drop_imp_fd = -1;
    tt_object *drop_nt = nullptr;
    bool drop_nt_pinned = false;
    tt_object *drop_nt_km = nullptr;
    bool drop_nt_km_pinned = false;
    tt_object *drop_imp_pin = nullptr;
    std::shared_ptr<kmt_mutex_obj> drop_km;
    if (mem != VK_NULL_HANDLE &&
        __builtin_expect(ext_mem_bloom.may_match((uint64_t)mem), 0)) {
        tt::SysvScopedLock l(vk_lock);
        auto *m = ext_mem_exports();
        auto it = m->find({ dev, (uint64_t)mem });
        if (it != m->end()) {
            ext_obj_key key = it->first;
            UINT imp_kmt = it->second.imp_kmt_handle;
            kmt_h = it->second.kmt_handle;
            drop_imp_fd = it->second.imp_fd_keep;
            drop_nt = it->second.nt_obj;
            drop_nt_pinned = it->second.nt_obj_pinned;
            drop_nt_km = it->second.nt_obj_km;
            drop_nt_km_pinned = it->second.nt_obj_km_pinned;
            drop_imp_pin = it->second.imp_nt_pin;
            drop_km = std::move(it->second.keyed_mutex);
            m->erase(it);
            ext_imp_kmt_del_locked(ext_mem_imp_kmts(), imp_kmt, key);
            ext_mem_bloom.remove_locked(key.handle);
            if (kmt_h && ext_transfer_kmt_locked(m, ext_mem_imp_kmts(), kmt_h)) kmt_h = 0;
        }
    }
    { vk_nosuspend ns; __atomic_load_n(&tt_real_vkFreeMemory, __ATOMIC_ACQUIRE)(dev, mem, NULL); }
    if (drop_imp_fd >= 0) close(drop_imp_fd);
    ext_drop_nt_obj(drop_nt, drop_nt_pinned);
    ext_drop_nt_obj(drop_nt_km, drop_nt_km_pinned);
    if (drop_imp_pin) tt_object_handle_unpin(drop_imp_pin);
    drop_km.reset();
    if (kmt_h) tt_kmt_release_vk_memory_kmt(kmt_h);
}

static VKT_WINAPI VkResult tt_vk_special_vkCreateSemaphore(VkDevice dev, const VkSemaphoreCreateInfo *ci, const VkAllocationCallbacks *a, VkSemaphore *out)
{
    (void)a;
    PFN_vkCreateSemaphore real_fn = __atomic_load_n(&tt_real_vkCreateSemaphore, __ATOMIC_ACQUIRE);
    if (!out || !vk_can_write(out, sizeof *out)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    auto zero_out = [&]() { VkSemaphore nil = VK_NULL_HANDLE; tt_poke_copy(out, &nil, sizeof nil); };
    VkSemaphoreCreateInfo ci_snap;
    if (!ci || !vk_read_val(ci, &ci_snap)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
    if (__builtin_expect(!ci_snap.pNext, 1)) {
        VkSemaphore local_h = VK_NULL_HANDLE;
        VkResult r;
        { vk_nosuspend ns; r = real_fn(dev, &ci_snap, NULL, &local_h); }
        if (__builtin_expect(r != VK_SUCCESS, 0)) { zero_out(); return r; }
        if (!tt_poke_copy(out, &local_h, sizeof local_h)) {
            if (auto dfn = __atomic_load_n(&tt_real_vkDestroySemaphore, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; dfn(dev, local_h, NULL); }
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        return r;
    }
    if (!vk_pnext_readable(ci_snap.pNext)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
    int last_mod = -1, idx = 0;
    for (const VkBaseInStructure *s = (const VkBaseInStructure *)ci_snap.pNext; s; idx++) {
        VkBaseInStructure hdr;
        if (!vk_read_val(s, &hdr)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
        if (hdr.sType == VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_CREATE_INFO) {
            VkExportSemaphoreCreateInfo es;
            if (!vk_read_val((const VkExportSemaphoreCreateInfo *)s, &es)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            if (es.handleTypes & WIN32_SEM_ALL_BITS) last_mod = idx;
        } else if (hdr.sType == VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_WIN32_HANDLE_INFO_KHR) {
            last_mod = idx;
        }
        s = hdr.pNext;
    }
    if (last_mod < 0) {
        VkSemaphore local_h = VK_NULL_HANDLE;
        VkResult r;
        { vk_nosuspend ns; r = real_fn(dev, &ci_snap, NULL, &local_h); }
        if (__builtin_expect(r != VK_SUCCESS, 0)) { zero_out(); return r; }
        if (!tt_poke_copy(out, &local_h, sizeof local_h)) {
            if (auto dfn = __atomic_load_n(&tt_real_vkDestroySemaphore, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; dfn(dev, local_h, NULL); }
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        return r;
    }

    VkSemaphoreCreateInfo c = ci_snap;
    c.pNext = NULL;
    const void **tail = &c.pNext;
    const void *after_last = NULL;
    std::optional<std::deque<std::vector<char>>> bufs;
    std::optional<std::deque<VkExportSemaphoreCreateInfo>> exp_copies;
    bool has_export_win32 = false;
    ext_export_meta meta = {};

    int i = 0;
    for (const VkBaseInStructure *s = (const VkBaseInStructure *)ci_snap.pNext; s && i <= last_mod; i++) {
        VkBaseInStructure hdr;
        if (!vk_read_val(s, &hdr)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
        if (i == last_mod) after_last = hdr.pNext;
        if (hdr.sType == VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_CREATE_INFO) {
            VkExportSemaphoreCreateInfo e;
            if (!vk_read_val((const VkExportSemaphoreCreateInfo *)s, &e)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            e.pNext = NULL;
            uint32_t orig_ht = (uint32_t)e.handleTypes;
            if (orig_ht & WIN32_SEM_ALL_BITS) meta.export_types |= (orig_ht & WIN32_SEM_ALL_BITS);
            e.handleTypes = sem_types_to_host(e.handleTypes);
            if (!vk_try_opt_deque_init(exp_copies) || !tt::try_deque_push_ok(*exp_copies)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            exp_copies->push_back(e);
            auto &stored = exp_copies->back();
            *tail = &stored; tail = &stored.pNext;
        } else if (hdr.sType == VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_WIN32_HANDLE_INFO_KHR) {
            VkExportSemaphoreWin32HandleInfoKHR_ ew;
            if (!vk_read_val((const VkExportSemaphoreWin32HandleInfoKHR_ *)s, &ew)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            has_export_win32 = true;
            if (!ext_copy_win32_name(ew.name, &meta.name)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            meta.access = ew.dwAccess;
            ext_copy_sa(ew.pAttributes, &meta.inherit, &meta.sd_raw);
        } else {
            if (!ext_append_cloned_pnext(s, bufs, &tail)) {
                zero_out();
                return VK_ERROR_OUT_OF_HOST_MEMORY;
            }
            if (bufs && !bufs->empty() && bufs->back().size() >= sizeof(VkSemaphoreTypeCreateInfo) &&
                ((const VkBaseInStructure *)bufs->back().data())->sType == VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO) {
                const auto *st = (const VkSemaphoreTypeCreateInfo *)bufs->back().data();
                meta.is_timeline = (st->semaphoreType == VK_SEMAPHORE_TYPE_TIMELINE);
                meta.initial_value = st->initialValue;
            }
        }
        s = hdr.pNext;
    }
    *tail = after_last;
    for (const VkBaseInStructure *s = (const VkBaseInStructure *)after_last; s;) {
        VkBaseInStructure hdr;
        if (!vk_read_val(s, &hdr)) break;
        if (hdr.sType == VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO) {
            VkSemaphoreTypeCreateInfo st;
            if (vk_read_val((const VkSemaphoreTypeCreateInfo *)s, &st)) {
                meta.is_timeline = (st.semaphoreType == VK_SEMAPHORE_TYPE_TIMELINE);
                meta.initial_value = st.initialValue;
            }
            break;
        }
        s = hdr.pNext;
    }

    VkSemaphore sem_h = VK_NULL_HANDLE;
    VkResult r;
    { vk_nosuspend ns; r = real_fn(dev, &c, NULL, &sem_h); }
    if (r == VK_ERROR_INVALID_EXTERNAL_HANDLE && meta.export_types != 0) {
        /* Host ICD lacks OPAQUE_FD_BIT for this semaphore type (e.g. lavapipe): create a local host
         * semaphore and synthesize the Win32/KMT sync handle in Titania. */
        VkSemaphoreCreateInfo c2 = ci_snap;
        c2.pNext = NULL;
        const void **t2 = &c2.pNext;
        std::optional<std::deque<std::vector<char>>> bufs2;
        int j = 0;
        for (const VkBaseInStructure *s = (const VkBaseInStructure *)ci_snap.pNext; s && j <= last_mod; j++) {
            VkBaseInStructure hdr;
            if (!vk_read_val(s, &hdr)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            if (hdr.sType != VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_CREATE_INFO &&
                hdr.sType != VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_WIN32_HANDLE_INFO_KHR) {
                if (!ext_append_cloned_pnext(s, bufs2, &t2)) {
                    zero_out();
                    return VK_ERROR_OUT_OF_HOST_MEMORY;
                }
            }
            s = hdr.pNext;
        }
        *t2 = after_last;
        { vk_nosuspend ns; r = real_fn(dev, &c2, NULL, &sem_h); }
        if (r == VK_SUCCESS) {
            meta.sw_sem = true;
            meta.sw_sync = tt_kmt_sync_create_sw(meta.initial_value, meta.is_timeline);
            if (!meta.sw_sync) {
                if (auto dfn = __atomic_load_n(&tt_real_vkDestroySemaphore, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; dfn(dev, sem_h, NULL); }
                zero_out();
                return VK_ERROR_OUT_OF_HOST_MEMORY;
            }
        }
    }
    if (r != VK_SUCCESS) { zero_out(); return r; }
    if (!tt_poke_copy(out, &sem_h, sizeof sem_h)) {
        if (auto dfn = __atomic_load_n(&tt_real_vkDestroySemaphore, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; dfn(dev, sem_h, NULL); }
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    if ((has_export_win32 || meta.export_types) && sem_h != VK_NULL_HANDLE) {
        bool tracked = false;
        {
            tt::SysvScopedLock l(vk_lock);
            auto *m = ext_sem_exports();
            ext_obj_key key{ dev, (uint64_t)sem_h };
            auto it = m->find(key);
            bool had_sw = false;
            if (it == m->end()) {
                if (tt::try_hash_insert_probe(*m)) {
                    it = m->emplace(key, ext_export_meta{}).first;
                    ext_sem_bloom.add_locked(key.handle);
                    tracked = true;
                }
            } else {
                had_sw = it->second.sw_sync != nullptr;
                ext_imp_kmt_del_locked(ext_sem_imp_kmts(), it->second.imp_kmt_handle, key);
                tracked = true;
            }
            if (tracked) {
                it->second = std::move(meta);
                ext_imp_kmt_add_locked(ext_sem_imp_kmts(), it->second.imp_kmt_handle, key);
                bool has_sw = it->second.sw_sync != nullptr;
                if (!had_sw && has_sw) sw_sem_bloom.add_locked(key.handle);
                else if (had_sw && !has_sw) sw_sem_bloom.remove_locked(key.handle);
            }
        }
        if (!tracked) {
            if (auto dfn = __atomic_load_n(&tt_real_vkDestroySemaphore, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; dfn(dev, sem_h, NULL); }
            zero_out();
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
    }
    return r;
}

static VKT_WINAPI void tt_vk_special_vkDestroySemaphore(VkDevice dev, VkSemaphore sem, const VkAllocationCallbacks *a)
{
    (void)a;
    UINT kmt_h = 0;
    int drop_imp_fd = -1;
    tt_object *drop_nt = nullptr;
    bool drop_nt_pinned = false;
    tt_object *drop_imp_pin = nullptr;
    std::shared_ptr<kmt_sync_obj> drop_sw_sync;
    if (sem != VK_NULL_HANDLE &&
        __builtin_expect(ext_sem_bloom.may_match((uint64_t)sem), 0)) {
        tt::SysvScopedLock l(vk_lock);
        auto *m = ext_sem_exports();
        auto it = m->find({ dev, (uint64_t)sem });
        if (it != m->end()) {
            ext_obj_key key = it->first;
            UINT imp_kmt = it->second.imp_kmt_handle;
            kmt_h = it->second.kmt_handle;
            drop_imp_fd = it->second.imp_fd_keep;
            drop_nt = it->second.nt_obj;
            drop_nt_pinned = it->second.nt_obj_pinned;
            drop_imp_pin = it->second.imp_nt_pin;
            drop_sw_sync = std::move(it->second.sw_sync);
            m->erase(it);
            ext_imp_kmt_del_locked(ext_sem_imp_kmts(), imp_kmt, key);
            ext_sem_bloom.remove_locked(key.handle);
            if (drop_sw_sync) sw_sem_bloom.remove_locked(key.handle);
            if (kmt_h && ext_transfer_kmt_locked(m, ext_sem_imp_kmts(), kmt_h)) kmt_h = 0;
        }
    }
    { vk_nosuspend ns; __atomic_load_n(&tt_real_vkDestroySemaphore, __ATOMIC_ACQUIRE)(dev, sem, NULL); }
    if (drop_imp_fd >= 0) close(drop_imp_fd);
    ext_drop_nt_obj(drop_nt, drop_nt_pinned);
    if (drop_imp_pin) tt_object_handle_unpin(drop_imp_pin);
    drop_sw_sync.reset();
    if (kmt_h) tt_kmt_release_vk_semaphore_kmt(kmt_h);
}

static VKT_WINAPI VkResult tt_vk_special_vkCreateFence(VkDevice dev, const VkFenceCreateInfo *ci, const VkAllocationCallbacks *a, VkFence *out)
{
    (void)a;
    PFN_vkCreateFence real_fn = __atomic_load_n(&tt_real_vkCreateFence, __ATOMIC_ACQUIRE);
    if (!out || !vk_can_write(out, sizeof *out)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    auto zero_out = [&]() { VkFence nil = VK_NULL_HANDLE; tt_poke_copy(out, &nil, sizeof nil); };
    VkFenceCreateInfo ci_snap;
    if (!ci || !vk_read_val(ci, &ci_snap)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
    if (__builtin_expect(!ci_snap.pNext, 1)) {
        VkFence local_h = VK_NULL_HANDLE;
        VkResult r;
        { vk_nosuspend ns; r = real_fn(dev, &ci_snap, NULL, &local_h); }
        if (__builtin_expect(r != VK_SUCCESS, 0)) { zero_out(); return r; }
        if (!tt_poke_copy(out, &local_h, sizeof local_h)) {
            if (auto dfn = __atomic_load_n(&tt_real_vkDestroyFence, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; dfn(dev, local_h, NULL); }
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        return r;
    }
    if (!vk_pnext_readable(ci_snap.pNext)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
    int last_mod = -1, idx = 0;
    for (const VkBaseInStructure *s = (const VkBaseInStructure *)ci_snap.pNext; s; idx++) {
        VkBaseInStructure hdr;
        if (!vk_read_val(s, &hdr)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
        if (hdr.sType == VK_STRUCTURE_TYPE_EXPORT_FENCE_CREATE_INFO) {
            VkExportFenceCreateInfo ef;
            if (!vk_read_val((const VkExportFenceCreateInfo *)s, &ef)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            if (ef.handleTypes & WIN32_FENCE_ALL_BITS) last_mod = idx;
        } else if (hdr.sType == VK_STRUCTURE_TYPE_EXPORT_FENCE_WIN32_HANDLE_INFO_KHR) {
            last_mod = idx;
        }
        s = hdr.pNext;
    }
    if (last_mod < 0) {
        VkFence local_h = VK_NULL_HANDLE;
        VkResult r;
        { vk_nosuspend ns; r = real_fn(dev, &ci_snap, NULL, &local_h); }
        if (__builtin_expect(r != VK_SUCCESS, 0)) { zero_out(); return r; }
        if (!tt_poke_copy(out, &local_h, sizeof local_h)) {
            if (auto dfn = __atomic_load_n(&tt_real_vkDestroyFence, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; dfn(dev, local_h, NULL); }
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        return r;
    }

    VkFenceCreateInfo c = ci_snap;
    c.pNext = NULL;
    const void **tail = &c.pNext;
    const void *after_last = NULL;
    std::optional<std::deque<std::vector<char>>> bufs;
    std::optional<std::deque<VkExportFenceCreateInfo>> exp_copies;
    bool has_export_win32 = false;
    ext_export_meta meta = {};

    int i = 0;
    for (const VkBaseInStructure *s = (const VkBaseInStructure *)ci_snap.pNext; s && i <= last_mod; i++) {
        VkBaseInStructure hdr;
        if (!vk_read_val(s, &hdr)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
        if (i == last_mod) after_last = hdr.pNext;
        if (hdr.sType == VK_STRUCTURE_TYPE_EXPORT_FENCE_CREATE_INFO) {
            VkExportFenceCreateInfo e;
            if (!vk_read_val((const VkExportFenceCreateInfo *)s, &e)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            e.pNext = NULL;
            uint32_t orig_ht = (uint32_t)e.handleTypes;
            if (orig_ht & WIN32_FENCE_ALL_BITS) meta.export_types |= (orig_ht & WIN32_FENCE_ALL_BITS);
            e.handleTypes = fence_types_to_host(e.handleTypes);
            if (!vk_try_opt_deque_init(exp_copies) || !tt::try_deque_push_ok(*exp_copies)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            exp_copies->push_back(e);
            auto &stored = exp_copies->back();
            *tail = &stored; tail = &stored.pNext;
        } else if (hdr.sType == VK_STRUCTURE_TYPE_EXPORT_FENCE_WIN32_HANDLE_INFO_KHR) {
            VkExportFenceWin32HandleInfoKHR_ ew;
            if (!vk_read_val((const VkExportFenceWin32HandleInfoKHR_ *)s, &ew)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            has_export_win32 = true;
            if (!ext_copy_win32_name(ew.name, &meta.name)) { zero_out(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            meta.access = ew.dwAccess;
            ext_copy_sa(ew.pAttributes, &meta.inherit, &meta.sd_raw);
        } else if (!ext_append_cloned_pnext(s, bufs, &tail)) {
            zero_out();
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        s = hdr.pNext;
    }
    *tail = after_last;

    VkFence fence_h = VK_NULL_HANDLE;
    VkResult r;
    { vk_nosuspend ns; r = real_fn(dev, &c, NULL, &fence_h); }
    if (r != VK_SUCCESS) { zero_out(); return r; }
    if (!tt_poke_copy(out, &fence_h, sizeof fence_h)) {
        if (auto dfn = __atomic_load_n(&tt_real_vkDestroyFence, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; dfn(dev, fence_h, NULL); }
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    if ((has_export_win32 || meta.export_types) && fence_h != VK_NULL_HANDLE) {
        bool tracked = false;
        {
            tt::SysvScopedLock l(vk_lock);
            auto *m = ext_fence_exports();
            ext_obj_key key{ dev, (uint64_t)fence_h };
            auto it = m->find(key);
            if (it == m->end()) {
                if (tt::try_hash_insert_probe(*m)) {
                    it = m->emplace(key, ext_export_meta{}).first;
                    ext_fence_bloom.add_locked(key.handle);
                    tracked = true;
                }
            } else {
                ext_imp_kmt_del_locked(ext_fence_imp_kmts(), it->second.imp_kmt_handle, key);
                tracked = true;
            }
            if (tracked) {
                it->second = std::move(meta);
                ext_imp_kmt_add_locked(ext_fence_imp_kmts(), it->second.imp_kmt_handle, key);
            }
        }
        if (!tracked) {
            if (auto dfn = __atomic_load_n(&tt_real_vkDestroyFence, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; dfn(dev, fence_h, NULL); }
            zero_out();
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
    }
    return r;
}

static VKT_WINAPI void tt_vk_special_vkDestroyFence(VkDevice dev, VkFence fence, const VkAllocationCallbacks *a)
{
    (void)a;
    UINT kmt_h = 0;
    int drop_imp_fd = -1;
    tt_object *drop_nt = nullptr;
    bool drop_nt_pinned = false;
    tt_object *drop_imp_pin = nullptr;
    if (fence != VK_NULL_HANDLE &&
        __builtin_expect(ext_fence_bloom.may_match((uint64_t)fence), 0)) {
        tt::SysvScopedLock l(vk_lock);
        auto *m = ext_fence_exports();
        auto it = m->find({ dev, (uint64_t)fence });
        if (it != m->end()) {
            ext_obj_key key = it->first;
            UINT imp_kmt = it->second.imp_kmt_handle;
            kmt_h = it->second.kmt_handle;
            drop_imp_fd = it->second.imp_fd_keep;
            drop_nt = it->second.nt_obj;
            drop_nt_pinned = it->second.nt_obj_pinned;
            drop_imp_pin = it->second.imp_nt_pin;
            m->erase(it);
            ext_imp_kmt_del_locked(ext_fence_imp_kmts(), imp_kmt, key);
            ext_fence_bloom.remove_locked(key.handle);
            if (kmt_h && ext_transfer_kmt_locked(m, ext_fence_imp_kmts(), kmt_h)) kmt_h = 0;
        }
    }
    { vk_nosuspend ns; __atomic_load_n(&tt_real_vkDestroyFence, __ATOMIC_ACQUIRE)(dev, fence, NULL); }
    if (drop_imp_fd >= 0) close(drop_imp_fd);
    ext_drop_nt_obj(drop_nt, drop_nt_pinned);
    if (drop_imp_pin) tt_object_handle_unpin(drop_imp_pin);
    if (kmt_h) tt_kmt_release_vk_fence_kmt(kmt_h);
}

static bool ext_handle_fault_filter(const EXCEPTION_RECORD *rec, void *)
{
    return rec && (rec->ExceptionCode == 0xC0000005u || rec->ExceptionCode == 0xC0000006u ||
                   rec->ExceptionCode == 0x80000001u /* STATUS_GUARD_PAGE_VIOLATION */);
}

[[gnu::noinline, gnu::cold]] static VkResult ext_write_handle_out_slow(HANDLE *pHandle, HANDLE h, tt_object *hold)
{
    /* Off-lock guest write via tt_guest_write inside tt_seh_guard: lets a guest VEH unprotect PAGE_READONLY
     * and continue execution (test_picture_1440 handle), while catching unhandled AVs without leaking h (H14A-10)
     * or suffering handle-slot ABA via tt_handle_close_if (H33-AV-04). Consumes hold. */
    struct ctx { HANDLE *dst; HANDLE h; } c = { pHandle, h };
    struct undo_ctx { HANDLE h; tt_object *o; };
    auto *uc = hold ? new (std::nothrow) undo_ctx{ h, hold } : nullptr;
    if (hold && !uc) {
        if (h) tt_handle_close_if(h, hold);
        tt_object_release(hold);
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    tt::UnwindUndo on_unwind(uc, [](void *p) {
        auto *u = (undo_ctx *)p;
        if (!u) return;
        if (u->o) {
            if (u->h) tt_handle_close_if(u->h, u->o);
            tt_object_release(u->o);
        }
        delete u;
    });
    DWORD code = 0;
    bool ok = tt_seh_guard([](void *p) {
        ctx *x = (ctx *)p;
        tt_guest_write(x->dst, &x->h, sizeof x->h);
    }, &c, ext_handle_fault_filter, nullptr, &code);
    on_unwind.end();
    delete uc;
    if (ok) {
        if (hold) tt_object_release(hold);
        return VK_SUCCESS;
    }
    if (hold) {
        if (h) tt_handle_close_if(h, hold);
        tt_object_release(hold);
    }
    return VK_ERROR_OUT_OF_HOST_MEMORY;
}

static inline VkResult ext_write_handle_out(HANDLE *pHandle, HANDLE h, tt_object *hold)
{
    if (__builtin_expect(tt_poke_copy(pHandle, &h, sizeof h), 1)) {
        if (hold) tt_object_release(hold);
        return VK_SUCCESS;
    }
    return ext_write_handle_out_slow(pHandle, h, hold);
}

static VkResult ext_get_memory_win32_handle_impl(VkDevice dev, const ext_win32_dev &d, VkDeviceMemory memory,
                                                 uint32_t ht, bool is_nv, bool is_nt, HANDLE *pHandle)
{
    HANDLE out_h = NULL;
    tt_object *out_hold = nullptr;
    VkResult res = [&]() -> VkResult {
        std::u16string name;
        DWORD access = 0;
        bool inherit = false;
        std::vector<BYTE> sd_raw;
        std::shared_ptr<kmt_mutex_obj> km;
        bool want_km = ext_mem_wants_km(d, ht, is_nv);
        tt_object *dup_nt = nullptr;
        DWORD dup_acc = 0;
        UINT cached_kmt = 0;
        tt_object *stale_nt = nullptr;
        bool stale_nt_pinned = false;
        VkResult lock_err = VK_SUCCESS;
        UINT probe_imp_kmt = 0;
        int fallback_fd = -1;
        {
            tt::SysvScopedLock l(vk_lock);
            auto *m = ext_mem_exports();
            auto it = m->find({ dev, (uint64_t)memory });
            uint32_t allowed = it != m->end() ? (is_nv ? it->second.nv_export_types : it->second.export_types) : 0u;
            uint32_t imp_allowed = it != m->end() ? (is_nv ? it->second.imp_nv_export_types : it->second.imp_export_types) : 0u;
            if (!((allowed | imp_allowed) & ht)) {
                lock_err = VK_ERROR_INVALID_EXTERNAL_HANDLE;
            } else if (!is_nt && it->second.kmt_handle) {
                cached_kmt = it->second.kmt_handle;
            } else if (!is_nt && (imp_allowed & ht) && it->second.imp_kmt_handle) {
                probe_imp_kmt = it->second.imp_kmt_handle;
                if (it->second.imp_fd_keep >= 0) fallback_fd = fcntl(it->second.imp_fd_keep, F_DUPFD_CLOEXEC, 0);
                km = it->second.keyed_mutex;
            } else {
                tt_object *&nt_slot = want_km ? it->second.nt_obj_km : it->second.nt_obj;
                DWORD &nt_acc_slot = want_km ? it->second.nt_access_km : it->second.nt_access;
                bool &nt_pin_slot = want_km ? it->second.nt_obj_km_pinned : it->second.nt_obj_pinned;
                if (is_nt && nt_slot) {
                    if (tt_object_handle_pin(nt_slot)) {
                        dup_nt = nt_slot;
                        dup_acc = nt_acc_slot;
                        inherit = it->second.inherit;
                    } else {
                        stale_nt = nt_slot;
                        stale_nt_pinned = nt_pin_slot;
                        nt_slot = nullptr;
                        nt_pin_slot = false;
                        nt_acc_slot = 0;
                    }
                }
                if (!dup_nt && is_nt && (imp_allowed & ht) && it->second.imp_nt_pin && (!want_km || it->second.keyed_mutex)) {
                    if (tt_object_handle_pin(it->second.imp_nt_pin)) {
                        dup_nt = it->second.imp_nt_pin;
                        dup_acc = 0x10000000u; /* GENERIC_ALL */
                        inherit = false;
                    }
                }
                if (!dup_nt) {
                    if (!(allowed & ht)) {
                        lock_err = VK_ERROR_INVALID_EXTERNAL_HANDLE;
                    } else {
                        name = it->second.name;
                        access = it->second.access;
                        inherit = it->second.inherit;
                        if (is_nt) sd_raw = it->second.sd_raw;
                        if (want_km || (!is_nt && it->second.keyed_mutex)) {
                            if (!it->second.keyed_mutex) it->second.keyed_mutex = tt_kmt_create_vk_keyed_mutex(0);
                            km = it->second.keyed_mutex;
                            if (want_km && !km) lock_err = VK_ERROR_OUT_OF_HOST_MEMORY;
                        }
                    }
                }
            }
        }
        ext_drop_nt_obj(stale_nt, stale_nt_pinned);
        if (lock_err != VK_SUCCESS) return lock_err;
        if (probe_imp_kmt) {
            int pfd = tt_kmt_dup_vk_memory_fd((HANDLE)(uintptr_t)probe_imp_kmt, NULL, false, nullptr, nullptr);
            if (pfd >= 0) {
                close(pfd);
                if (fallback_fd >= 0) close(fallback_fd);
                out_h = (HANDLE)(uintptr_t)probe_imp_kmt;
                return VK_SUCCESS;
            }
            if (fallback_fd < 0) return VK_ERROR_INVALID_EXTERNAL_HANDLE;
            UINT kmt_h = 0;
            HANDLE h = NULL;
            if (!tt_kmt_export_vk_memory_sd(fallback_fd, false, NULL, 0, false, km, nullptr, 0, &h, &kmt_h))
                return VK_ERROR_OUT_OF_HOST_MEMORY;
            UINT drop_kmt = 0;
            bool erased = false;
            {
                tt::SysvScopedLock l(vk_lock);
                auto *m = ext_mem_exports();
                auto it = m->find({ dev, (uint64_t)memory });
                if (it != m->end()) {
                    if (!it->second.kmt_handle) {
                        ext_imp_kmt_del_locked(ext_mem_imp_kmts(), it->second.imp_kmt_handle, it->first);
                        it->second.kmt_handle = kmt_h;
                        it->second.imp_kmt_handle = 0;
                    } else { h = (HANDLE)(uintptr_t)it->second.kmt_handle; drop_kmt = kmt_h; }
                } else {
                    drop_kmt = kmt_h;
                    erased = true;
                }
            }
            if (drop_kmt) tt_kmt_release_vk_memory_kmt(drop_kmt);
            if (erased) return VK_ERROR_INVALID_EXTERNAL_HANDLE;
            out_h = h;
            return VK_SUCCESS;
        }
        if (cached_kmt) {   /* (the program's memory is written without the lock: it may raise) */
            out_h = (HANDLE)(uintptr_t)cached_kmt;
            return VK_SUCCESS;
        }
        if (dup_nt) {
            HANDLE h = ext_alloc_dup_nt(dup_nt, dup_acc, inherit, &out_hold);
            if (!h) return VK_ERROR_OUT_OF_HOST_MEMORY;
            out_h = h;
            return VK_SUCCESS;
        }

        VkMemoryGetFdInfoKHR fi = { VK_STRUCTURE_TYPE_MEMORY_GET_FD_INFO_KHR, NULL, memory, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT };
        int fd = -1;
        VkResult r;
        { vk_nosuspend ns; r = d.get_memory_fd(dev, &fi, &fd); }
        if (r != VK_SUCCESS) return r;

        UINT kmt_h = 0;
        HANDLE h = NULL;
        if (!tt_kmt_export_vk_memory_sd(fd, is_nt, name.empty() ? NULL : (const WCHAR *)name.c_str(), access, inherit, km,
                                        sd_raw.empty() ? nullptr : sd_raw.data(), sd_raw.size(), &h, &kmt_h, is_nt ? &out_hold : nullptr)) {
            if (is_nt && !name.empty()) {
                tt_object *stale2 = nullptr;
                bool stale2_pinned = false;
                {
                    tt::SysvScopedLock l(vk_lock);
                    auto *m = ext_mem_exports();
                    auto it = m->find({ dev, (uint64_t)memory });
                    if (it != m->end()) {
                        tt_object *&nt_slot = want_km ? it->second.nt_obj_km : it->second.nt_obj;
                        DWORD &nt_acc_slot = want_km ? it->second.nt_access_km : it->second.nt_access;
                        bool &nt_pin_slot = want_km ? it->second.nt_obj_km_pinned : it->second.nt_obj_pinned;
                        if (nt_slot) {
                            if (tt_object_handle_pin(nt_slot)) {
                                dup_nt = nt_slot;
                                dup_acc = nt_acc_slot;
                                inherit = it->second.inherit;
                            } else {
                                stale2 = nt_slot;
                                stale2_pinned = nt_pin_slot;
                                nt_slot = nullptr;
                                nt_pin_slot = false;
                                nt_acc_slot = 0;
                            }
                        }
                    }
                }
                ext_drop_nt_obj(stale2, stale2_pinned);
            }
            if (dup_nt) {
                HANDLE dh = ext_alloc_dup_nt(dup_nt, dup_acc, inherit, &out_hold);
                if (!dh) return VK_ERROR_OUT_OF_HOST_MEMORY;
                out_h = dh;
                return VK_SUCCESS;
            }
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        if (is_nt)
            ext_cache_nt_obj(ext_mem_exports(), dev, (uint64_t)memory, h, name.empty(), want_km);
        if (!is_nt && kmt_h) {
            UINT drop_dup = 0;
            bool erased = false;
            {
                tt::SysvScopedLock l(vk_lock);
                auto *m = ext_mem_exports();
                auto it = m->find({ dev, (uint64_t)memory });
                if (it == m->end()) {
                    drop_dup = kmt_h;
                    erased = true;
                } else {
                    if (km && !it->second.keyed_mutex) it->second.keyed_mutex = km;
                    if (it->second.kmt_handle) {
                        drop_dup = kmt_h;
                        h = (HANDLE)(uintptr_t)it->second.kmt_handle;
                    } else {
                        it->second.kmt_handle = kmt_h;
                    }
                }
            }
            if (drop_dup) tt_kmt_release_vk_memory_kmt(drop_dup);
            if (erased) return VK_ERROR_INVALID_EXTERNAL_HANDLE;
        }
        out_h = h;
        return VK_SUCCESS;
    }();
    if (res != VK_SUCCESS) {
        if (out_hold) tt_object_release(out_hold);
        return res;
    }
    return ext_write_handle_out(pHandle, out_h, out_hold);
}

static VKT_WINAPI VkResult tt_vkGetMemoryWin32HandleKHR(VkDevice dev, const VkMemoryGetWin32HandleInfoKHR_ *info, HANDLE *pHandle)
{
    VkMemoryGetWin32HandleInfoKHR_ info_snap;
    if (!dev || !info || !pHandle || !tt_peek_copy(&info_snap, info, sizeof info_snap) || !info_snap.memory)
        return VK_ERROR_INVALID_EXTERNAL_HANDLE;
    uint32_t ht = (uint32_t)info_snap.handleType;
    bool is_nt = ext_single_bit_in(ht, WIN32_MEM_NT_BITS);
    bool is_kmt = ext_single_bit_in(ht, WIN32_MEM_KMT_BITS);
    if (!is_nt && !is_kmt) return VK_ERROR_INVALID_EXTERNAL_HANDLE;

    ext_win32_dev d = {};
    if (!ext_win32_dev_lookup(dev, &d) || !d.ext_mem_win32 || !d.get_memory_fd) return VK_ERROR_EXTENSION_NOT_PRESENT;
    return ext_get_memory_win32_handle_impl(dev, d, info_snap.memory, ht, false, is_nt, pHandle);
}

static VKT_WINAPI VkResult tt_vkGetMemoryWin32HandleNV(VkDevice dev, VkDeviceMemory memory,
                                                       VkExternalMemoryHandleTypeFlagsNV handleType, HANDLE *pHandle)
{
    if (!dev || !memory || !pHandle) return VK_ERROR_INVALID_EXTERNAL_HANDLE;
    uint32_t ht = (uint32_t)handleType;
    bool is_nt = ext_single_bit_in(ht, NV_MEM_NT_BITS);
    bool is_kmt = ext_single_bit_in(ht, NV_MEM_KMT_BITS);
    if (!is_nt && !is_kmt) return VK_ERROR_INVALID_EXTERNAL_HANDLE;

    ext_win32_dev d = {};
    if (!ext_win32_dev_lookup(dev, &d) || !d.ext_nv_mem_win32 || !d.get_memory_fd) return VK_ERROR_EXTENSION_NOT_PRESENT;
    return ext_get_memory_win32_handle_impl(dev, d, memory, ht, true, is_nt, pHandle);
}

static VKT_WINAPI VkResult tt_vkGetMemoryWin32HandlePropertiesKHR(VkDevice dev, VkExternalMemoryHandleTypeFlagBits handleType,
                                                                  HANDLE handle, VkMemoryWin32HandlePropertiesKHR_ *props)
{
    if (!dev || !props || !vk_can_write(props, sizeof *props)) return VK_ERROR_INVALID_EXTERNAL_HANDLE;
    uint32_t ht = (uint32_t)handleType;
    bool is_nt = ext_single_bit_in(ht, WIN32_MEM_NT_BITS);
    bool is_kmt = ext_single_bit_in(ht, WIN32_MEM_KMT_BITS);
    if (!is_nt && !is_kmt) return VK_ERROR_INVALID_EXTERNAL_HANDLE;

    ext_win32_dev d = {};
    if (!ext_win32_dev_lookup(dev, &d) || !d.ext_mem_win32) return VK_ERROR_EXTENSION_NOT_PRESENT;

    int fd = tt_kmt_dup_vk_memory_fd(handle, NULL, is_nt);
    if (fd < 0) return VK_ERROR_INVALID_EXTERNAL_HANDLE;

    /* Per VUID-vkGetMemoryFdPropertiesKHR-handleType-00674, OPAQUE_FD_BIT is not allowed here;
     * probe DMA_BUF_BIT_EXT (supported by Mesa RADV/ANV for exported opaque fds) and fall back to
     * physical device memory types for ICDs whose opaque fds are not dma-bufs. */
    VkMemoryFdPropertiesKHR fp = { VK_STRUCTURE_TYPE_MEMORY_FD_PROPERTIES_KHR, NULL, 0 };
    VkResult r = VK_ERROR_INVALID_EXTERNAL_HANDLE;
    if (d.get_memory_fd_props) {
        vk_nosuspend ns;
        r = d.get_memory_fd_props(dev, VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT, fd, &fp);
    }
    close(fd);
    if (r == VK_SUCCESS && fp.memoryTypeBits) {
        return tt_poke_copy(&props->memoryTypeBits, &fp.memoryTypeBits, sizeof fp.memoryTypeBits)
            ? VK_SUCCESS : VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    PFN_vkGetPhysicalDeviceMemoryProperties mp_fn = __atomic_load_n(&tt_real_vkGetPhysicalDeviceMemoryProperties, __ATOMIC_ACQUIRE);
    if (mp_fn && d.pd) {
        VkPhysicalDeviceMemoryProperties mp = {};
        { vk_nosuspend ns; mp_fn(d.pd, &mp); }
        uint32_t bits = mp.memoryTypeCount >= 32 ? ~0u : ((1u << mp.memoryTypeCount) - 1u);
        return tt_poke_copy(&props->memoryTypeBits, &bits, sizeof bits)
            ? VK_SUCCESS : VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    return VK_ERROR_INVALID_EXTERNAL_HANDLE;
}

extern void tt_named_enumerate(std::vector<std::tuple<std::string, int, int>> &out);

static tt_object *ext_pin_imported_nt(HANDLE handle, const WCHAR *name)
{
    if (handle) {
        DWORD acc = 0;
        tt_object *obj = tt_handle_get_ms(handle, TT_OBJ_CUSTOM, &acc);
        if (!obj) return nullptr;
        tt_object *pinned = (obj->u.custom.kind == TT_KMT_NT_KIND && tt_object_handle_pin(obj)) ? obj : nullptr;
        tt_object_release(obj);
        return pinned;
    }
    if (!name) return nullptr;
    std::u16string wname;
    if (!ext_copy_win32_name(name, &wname) || wname.empty()) return nullptr;
    const char16_t *s = wname.data();
    size_t n = wname.size();
    std::u16string prefix;
    const char16_t *pfx_p = u"Session\\1\\";
    size_t pfx_n = 10u;
    auto has_pfx = [](const char16_t *p, size_t len, const char *lit, size_t *out_len) -> bool {
        size_t m = strlen(lit);
        if (len < m) return false;
        for (size_t i = 0; i < m; i++) {
            char16_t c = p[i];
            if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
            char l = lit[i];
            if (l >= 'A' && l <= 'Z') l += 'a' - 'A';
            if (c != (char16_t)(unsigned char)l) return false;
        }
        *out_len = m;
        return true;
    };
    size_t plen = 0;
    if (s[0] == u'\\') {
        if (has_pfx(s, n, "\\BaseNamedObjects\\", &plen)) { pfx_p = u"Global\\"; pfx_n = 7u; s += plen; n -= plen; }
        else if (has_pfx(s, n, "\\Sessions\\", &plen)) {
            s += plen; n -= plen;
            size_t d = 0;
            while (d < n && s[d] >= u'0' && s[d] <= u'9') d++;
            if (!d || d >= n || s[d] != u'\\') return nullptr;
            const char16_t *sess = s;
            s += d; n -= d;
            if (!has_pfx(s, n, "\\BaseNamedObjects\\", &plen)) return nullptr;
            s += plen; n -= plen;
            size_t pneed = 0;
            if (!tt::checked_add(d, (size_t)9u, &pneed) || !tt::try_str_reserve(prefix, pneed)) return nullptr;
            prefix.assign(u"Session\\");
            prefix.append(sess, d);
            prefix.push_back(u'\\');
            pfx_p = prefix.data();
            pfx_n = prefix.size();
        } else return nullptr;
    } else if (has_pfx(s, n, "Global\\", &plen)) { pfx_p = u"Global\\"; pfx_n = 7u; s += plen; n -= plen; }
    else if (has_pfx(s, n, "Local\\", &plen)) { s += plen; n -= plen; }
    if (!n) return nullptr;
    for (size_t i = 0; i < n; i++) if (s[i] == u'\\') return nullptr;
    std::u16string u16;
    size_t un = 0;
    if (!tt::checked_add(pfx_n, n, &un) || un > (size_t)INT_MAX || !tt::try_str_reserve(u16, un)) return nullptr;
    u16.assign(pfx_p, pfx_n);
    u16.append(s, n);
    char *utf8 = tt_w2u((const WCHAR *)u16.data(), (int)u16.size());
    if (!utf8) return nullptr;
    DWORD err = 0;
    char *cn = tt_pns_translate(utf8, &err);
    if (err) { free(cn); free(utf8); return nullptr; }
    const char *canon = cn ? cn : utf8;
    tt_object *o = tt_named_open(canon);
    if (!o) {
        std::vector<std::tuple<std::string, int, int>> live;
        tt_named_enumerate(live);
        for (const auto &e : live) {
            if (std::get<1>(e) == TT_OBJ_CUSTOM && std::get<2>(e) == TT_KMT_NT_KIND &&
                tt_ascii_ieq(std::get<0>(e).c_str(), canon)) {
                o = tt_named_open(std::get<0>(e).c_str());
                if (o) break;
            }
        }
    }
    free(cn);
    free(utf8);
    if (o && (o->type != TT_OBJ_CUSTOM || o->u.custom.kind != TT_KMT_NT_KIND)) {
        tt_object_handle_unpin(o);
        return nullptr;
    }
    return o;
}

static VKT_WINAPI VkResult tt_vkGetSemaphoreWin32HandleKHR(VkDevice dev, const VkSemaphoreGetWin32HandleInfoKHR_ *info, HANDLE *pHandle)
{
    VkSemaphoreGetWin32HandleInfoKHR_ info_snap;
    if (!dev || !info || !pHandle || !tt_peek_copy(&info_snap, info, sizeof info_snap) || !info_snap.semaphore)
        return VK_ERROR_INVALID_EXTERNAL_HANDLE;
    VkSemaphore sem = info_snap.semaphore;
    uint32_t ht = (uint32_t)info_snap.handleType;
    bool is_nt = ext_single_bit_in(ht, WIN32_SEM_NT_BITS);
    bool is_kmt = ext_single_bit_in(ht, WIN32_SEM_KMT_BITS);
    if (!is_nt && !is_kmt) return VK_ERROR_INVALID_EXTERNAL_HANDLE;

    ext_win32_dev d = {};
    if (!ext_win32_dev_lookup(dev, &d) || !d.ext_sem_win32 || !d.get_semaphore_fd) return VK_ERROR_EXTENSION_NOT_PRESENT;

    HANDLE out_h = NULL;
    tt_object *out_hold = nullptr;
    VkResult res = [&]() -> VkResult {
        std::u16string name;
        DWORD access = 0;
        bool inherit = false;
        std::vector<BYTE> sd_raw;
        tt_object *dup_nt = nullptr;
        DWORD dup_acc = 0;
        UINT cached_kmt = 0;
        bool sw_sem = false;
        bool is_timeline = false;
        std::shared_ptr<kmt_sync_obj> sw_sync;
        uint64_t init_val = 0;
        tt_object *stale_nt = nullptr;
        bool stale_nt_pinned = false;
        VkResult lock_err = VK_SUCCESS;
        UINT probe_imp_kmt = 0;
        bool fallback_nt = false;
        int fallback_fd = -1;
        {
            tt::SysvScopedLock l(vk_lock);
            auto *m = ext_sem_exports();
            auto it = m->find({ dev, (uint64_t)sem });
            uint32_t allowed = it != m->end() ? it->second.export_types : 0u;
            uint32_t imp_allowed = it != m->end() ? it->second.imp_export_types : 0u;
            /* Do not forward non-exportable semaphores to host vkGetSemaphoreFdKHR (Mesa/lavapipe jumps to NULL
             * when export_opaque_fd is absent on a non-exportable timeline semaphore). */
            if (!((allowed | imp_allowed) & ht)) {
                lock_err = VK_ERROR_INVALID_EXTERNAL_HANDLE;
            } else {
                sw_sem = it->second.sw_sem;
                is_timeline = it->second.is_timeline;
                sw_sync = it->second.sw_sync;
                init_val = it->second.initial_value;
                if (!is_nt && it->second.kmt_handle) {
                    cached_kmt = it->second.kmt_handle;
                } else if (!is_nt && (imp_allowed & ht) && it->second.imp_kmt_handle) {
                    probe_imp_kmt = it->second.imp_kmt_handle;
                    if (!sw_sem && it->second.imp_fd_keep >= 0) fallback_fd = fcntl(it->second.imp_fd_keep, F_DUPFD_CLOEXEC, 0);
                } else {
                    if (is_nt && it->second.nt_obj) {
                        if (tt_object_handle_pin(it->second.nt_obj)) {
                            dup_nt = it->second.nt_obj;
                            dup_acc = it->second.nt_access;
                            inherit = it->second.inherit;
                        } else {
                            stale_nt = it->second.nt_obj;
                            stale_nt_pinned = it->second.nt_obj_pinned;
                            it->second.nt_obj = nullptr;
                            it->second.nt_obj_pinned = false;
                            it->second.nt_access = 0;
                        }
                    }
                    if (!dup_nt && is_nt && (imp_allowed & ht) && it->second.imp_nt_pin) {
                        if (tt_object_handle_pin(it->second.imp_nt_pin)) {
                            dup_nt = it->second.imp_nt_pin;
                            dup_acc = 0x10000000u; /* GENERIC_ALL */
                            inherit = false;
                        }
                    }
                    if (!dup_nt && is_nt && (imp_allowed & ht) && (it->second.imp_fd_keep >= 0 || (sw_sem && sw_sync))) {
                        fallback_nt = true;
                        if (!sw_sem && it->second.imp_fd_keep >= 0) fallback_fd = fcntl(it->second.imp_fd_keep, F_DUPFD_CLOEXEC, 0);
                    }
                    if (!dup_nt && !fallback_nt) {
                        if (!(allowed & ht)) {
                            lock_err = VK_ERROR_INVALID_EXTERNAL_HANDLE;
                        } else {
                            name = it->second.name;
                            access = it->second.access;
                            inherit = it->second.inherit;
                            if (is_nt) sd_raw = it->second.sd_raw;
                        }
                    }
                }
            }
        }
        ext_drop_nt_obj(stale_nt, stale_nt_pinned);
        if (lock_err != VK_SUCCESS) return lock_err;
        if (fallback_nt) {
            if (!sw_sem && fallback_fd < 0) return VK_ERROR_INVALID_EXTERNAL_HANDLE;
            UINT kmt_h = 0;
            HANDLE h = NULL;
            if (!tt_kmt_export_vk_semaphore_sd(fallback_fd, true, NULL, 0x10000000u, false, nullptr, 0, &h, &kmt_h,
                                               sw_sem, init_val, nullptr, sw_sync, is_timeline, &out_hold))
                return VK_ERROR_OUT_OF_HOST_MEMORY;
            ext_cache_nt_obj(ext_sem_exports(), dev, (uint64_t)sem, h, true);
            out_h = h;
            return VK_SUCCESS;
        }
        if (probe_imp_kmt) {
            int pfd = -1;
            bool psw = false;
            if (tt_kmt_resolve_vk_semaphore((HANDLE)(uintptr_t)probe_imp_kmt, NULL, false, &pfd, &psw, nullptr)) {
                if (pfd >= 0) close(pfd);
                if (fallback_fd >= 0) close(fallback_fd);
                out_h = (HANDLE)(uintptr_t)probe_imp_kmt;
                return VK_SUCCESS;
            }
            if (!sw_sem && fallback_fd < 0) return VK_ERROR_INVALID_EXTERNAL_HANDLE;
            UINT kmt_h = 0;
            HANDLE h = NULL;
            if (!tt_kmt_export_vk_semaphore_sd(fallback_fd, false, NULL, 0, false, nullptr, 0, &h, &kmt_h,
                                               sw_sem, init_val, nullptr, sw_sync, is_timeline))
                return VK_ERROR_OUT_OF_HOST_MEMORY;
            UINT drop_kmt = 0;
            bool erased = false;
            {
                tt::SysvScopedLock l(vk_lock);
                auto *m = ext_sem_exports();
                auto it = m->find({ dev, (uint64_t)sem });
                if (it != m->end()) {
                    if (!it->second.kmt_handle) {
                        ext_imp_kmt_del_locked(ext_sem_imp_kmts(), it->second.imp_kmt_handle, it->first);
                        it->second.kmt_handle = kmt_h;
                        it->second.imp_kmt_handle = 0;
                    } else { h = (HANDLE)(uintptr_t)it->second.kmt_handle; drop_kmt = kmt_h; }
                } else {
                    drop_kmt = kmt_h;
                    erased = true;
                }
            }
            if (drop_kmt) tt_kmt_release_vk_semaphore_kmt(drop_kmt);
            if (erased) return VK_ERROR_INVALID_EXTERNAL_HANDLE;
            out_h = h;
            return VK_SUCCESS;
        }
        if (cached_kmt) {
            out_h = (HANDLE)(uintptr_t)cached_kmt;
            return VK_SUCCESS;
        }
        if (dup_nt) {
            HANDLE h = ext_alloc_dup_nt(dup_nt, dup_acc, inherit, &out_hold);
            if (!h) return VK_ERROR_OUT_OF_HOST_MEMORY;
            out_h = h;
            return VK_SUCCESS;
        }

        int fd = -1;
        if (!sw_sem) {
            VkSemaphoreGetFdInfoKHR fi = { VK_STRUCTURE_TYPE_SEMAPHORE_GET_FD_INFO_KHR, NULL, sem, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_FD_BIT };
            VkResult r;
            { vk_nosuspend ns; r = d.get_semaphore_fd(dev, &fi, &fd); }
            if (r != VK_SUCCESS) return r;
        }

        UINT kmt_h = 0;
        HANDLE h = NULL;
        std::shared_ptr<kmt_sync_obj> exported_sync;
        if (!tt_kmt_export_vk_semaphore_sd(fd, is_nt, name.empty() ? NULL : (const WCHAR *)name.c_str(), access, inherit,
                                           sd_raw.empty() ? nullptr : sd_raw.data(), sd_raw.size(), &h, &kmt_h,
                                           sw_sem, init_val, sw_sem ? &exported_sync : nullptr, sw_sync, is_timeline,
                                           is_nt ? &out_hold : nullptr)) {
            if (is_nt && !name.empty()) {
                tt_object *stale2 = nullptr;
                bool stale2_pinned = false;
                {
                    tt::SysvScopedLock l(vk_lock);
                    auto *m = ext_sem_exports();
                    auto it = m->find({ dev, (uint64_t)sem });
                    if (it != m->end() && it->second.nt_obj) {
                        if (tt_object_handle_pin(it->second.nt_obj)) {
                            dup_nt = it->second.nt_obj;
                            dup_acc = it->second.nt_access;
                            inherit = it->second.inherit;
                        } else {
                            stale2 = it->second.nt_obj;
                            stale2_pinned = it->second.nt_obj_pinned;
                            it->second.nt_obj = nullptr;
                            it->second.nt_obj_pinned = false;
                            it->second.nt_access = 0;
                        }
                    }
                }
                ext_drop_nt_obj(stale2, stale2_pinned);
            }
            if (dup_nt) {
                HANDLE dh = ext_alloc_dup_nt(dup_nt, dup_acc, inherit, &out_hold);
                if (!dh) return VK_ERROR_OUT_OF_HOST_MEMORY;
                out_h = dh;
                return VK_SUCCESS;
            }
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        if (sw_sem && exported_sync && !sw_sync) {
            tt::SysvScopedLock l(vk_lock);
            auto *m = ext_sem_exports();
            auto it = m->find({ dev, (uint64_t)sem });
            if (it != m->end() && !it->second.sw_sync) {
                it->second.sw_sync = std::move(exported_sync);
                sw_sem_bloom.add_locked((uint64_t)sem);
            }
        }
        if (is_nt)
            ext_cache_nt_obj(ext_sem_exports(), dev, (uint64_t)sem, h, name.empty());
        if (!is_nt && kmt_h) {
            UINT drop_dup = 0;
            bool erased = false;
            {
                tt::SysvScopedLock l(vk_lock);
                auto *m = ext_sem_exports();
                auto it = m->find({ dev, (uint64_t)sem });
                if (it == m->end()) {
                    drop_dup = kmt_h;
                    erased = true;
                } else if (it->second.kmt_handle) {
                    drop_dup = kmt_h;
                    h = (HANDLE)(uintptr_t)it->second.kmt_handle;
                } else {
                    it->second.kmt_handle = kmt_h;
                }
            }
            if (drop_dup) tt_kmt_release_vk_semaphore_kmt(drop_dup);
            if (erased) return VK_ERROR_INVALID_EXTERNAL_HANDLE;
        }
        out_h = h;
        return VK_SUCCESS;
    }();
    if (res != VK_SUCCESS) {
        if (out_hold) tt_object_release(out_hold);
        return res;
    }
    return ext_write_handle_out(pHandle, out_h, out_hold);
}

static VKT_WINAPI VkResult tt_vkImportSemaphoreWin32HandleKHR(VkDevice dev, const VkImportSemaphoreWin32HandleInfoKHR_ *info)
{
    VkImportSemaphoreWin32HandleInfoKHR_ info_snap;
    if (!dev || !info || !tt_peek_copy(&info_snap, info, sizeof info_snap) || !info_snap.semaphore)
        return VK_ERROR_INVALID_EXTERNAL_HANDLE;
    uint32_t ht = (uint32_t)info_snap.handleType;
    bool is_nt = ext_single_bit_in(ht, WIN32_SEM_NT_BITS);
    bool is_kmt = ext_single_bit_in(ht, WIN32_SEM_KMT_BITS);
    if (!is_nt && !is_kmt) return VK_ERROR_INVALID_EXTERNAL_HANDLE;

    ext_win32_dev d = {};
    if (!ext_win32_dev_lookup(dev, &d) || !d.ext_sem_win32 || !d.import_semaphore_fd) return VK_ERROR_EXTENSION_NOT_PRESENT;

    bool is_sw_sem = false;
    bool imp_is_timeline = false;
    int fd = -1;
    std::shared_ptr<kmt_sync_obj> imp_sync;
    if (!tt_kmt_resolve_vk_semaphore(info_snap.handle, info_snap.name, is_nt, &fd, &is_sw_sem, &imp_sync, &imp_is_timeline))
        return VK_ERROR_INVALID_EXTERNAL_HANDLE;

    bool permanent = !(info_snap.flags & VK_SEMAPHORE_IMPORT_TEMPORARY_BIT);
    int imp_fd_keep = -1;
    tt_object *imp_nt_pin = nullptr;
    if (permanent) {
        if (is_kmt) {
            if (!is_sw_sem && fd >= 0) imp_fd_keep = fcntl(fd, F_DUPFD_CLOEXEC, 0);
        } else if (is_nt) {
            imp_nt_pin = ext_pin_imported_nt(info_snap.handle, info_snap.name);
            if (!imp_nt_pin && !is_sw_sem && fd >= 0) imp_fd_keep = fcntl(fd, F_DUPFD_CLOEXEC, 0);
        }
    }

    VkResult r = VK_SUCCESS;
    if (is_sw_sem) {
        if (fd >= 0) close(fd);
    } else {
        VkImportSemaphoreFdInfoKHR fi = { VK_STRUCTURE_TYPE_IMPORT_SEMAPHORE_FD_INFO_KHR, NULL, info_snap.semaphore, info_snap.flags,
                                          VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_FD_BIT, fd };
        { vk_nosuspend ns; r = d.import_semaphore_fd(dev, &fi); }
        if (r != VK_SUCCESS) {
            close(fd);
            if (imp_fd_keep >= 0) close(imp_fd_keep);
            if (imp_nt_pin) tt_object_handle_unpin(imp_nt_pin);
            return r;
        }
    }

    if (permanent || is_sw_sem) {
        UINT old_kmt = 0;
        int old_imp_fd = -1;
        tt_object *old_nt = nullptr;
        bool old_nt_pinned = false;
        tt_object *old_imp_pin = nullptr;
        std::shared_ptr<kmt_sync_obj> old_sw_sync;
        bool tracked = false;
        {
            tt::SysvScopedLock l(vk_lock);
            auto *m = ext_sem_exports();
            ext_obj_key key{ dev, (uint64_t)info_snap.semaphore };
            auto it = m->find(key);
            if (it == m->end()) {
                if (tt::try_hash_insert_probe(*m)) {
                    it = m->emplace(key, ext_export_meta{}).first;
                    ext_sem_bloom.add_locked(key.handle);
                    tracked = true;
                }
            } else {
                tracked = true;
            }
            if (tracked) {
                auto &meta = it->second;
                bool had_sw = meta.sw_sync != nullptr;
                old_sw_sync = std::move(meta.sw_sync);
                if (permanent) {
                    old_kmt = meta.kmt_handle;
                    old_imp_fd = meta.imp_fd_keep;
                    old_nt = meta.nt_obj;
                    old_nt_pinned = meta.nt_obj_pinned;
                    old_imp_pin = meta.imp_nt_pin;
                    meta.kmt_handle = 0;
                    meta.nt_obj = nullptr;
                    meta.nt_obj_pinned = false;
                    meta.nt_access = 0;
                    meta.imp_export_types = ht;
                    UINT new_imp_kmt = is_kmt ? (UINT)(uintptr_t)info_snap.handle : 0;
                    if (meta.imp_kmt_handle != new_imp_kmt) {
                        ext_imp_kmt_del_locked(ext_sem_imp_kmts(), meta.imp_kmt_handle, key);
                        meta.imp_kmt_handle = new_imp_kmt;
                        ext_imp_kmt_add_locked(ext_sem_imp_kmts(), new_imp_kmt, key);
                    }
                    meta.imp_fd_keep = imp_fd_keep;
                    meta.imp_nt_pin = imp_nt_pin;
                    if (old_kmt && ext_transfer_kmt_locked(m, ext_sem_imp_kmts(), old_kmt)) old_kmt = 0;
                }
                meta.sw_sem = is_sw_sem;
                meta.sw_sync = std::move(imp_sync);
                meta.is_timeline = imp_is_timeline || (ht == VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_D3D12_FENCE_BIT);
                bool has_sw = meta.sw_sync != nullptr;
                if (!had_sw && has_sw) sw_sem_bloom.add_locked(key.handle);
                else if (had_sw && !has_sw) sw_sem_bloom.remove_locked(key.handle);
            }
        }
        if (!tracked) {
            if (imp_fd_keep >= 0) close(imp_fd_keep);
            if (imp_nt_pin) tt_object_handle_unpin(imp_nt_pin);
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        if (old_imp_fd >= 0) close(old_imp_fd);
        ext_drop_nt_obj(old_nt, old_nt_pinned);
        if (old_imp_pin) tt_object_handle_unpin(old_imp_pin);
        old_sw_sync.reset();
        if (old_kmt) tt_kmt_release_vk_semaphore_kmt(old_kmt);
    } else if (__builtin_expect(sw_sem_bloom.may_match((uint64_t)info_snap.semaphore), 0)) {
        /* Temporary non-sw FD import over a previously sw_sync-backed semaphore: clear stale sw_sync. */
        std::shared_ptr<kmt_sync_obj> old_sw_sync;
        {
            tt::SysvScopedLock l(vk_lock);
            auto *m = ext_sem_exports();
            auto it = m->find({ dev, (uint64_t)info_snap.semaphore });
            if (it != m->end() && it->second.sw_sync) {
                old_sw_sync = std::move(it->second.sw_sync);
                it->second.sw_sem = false;
                sw_sem_bloom.remove_locked((uint64_t)info_snap.semaphore);
            }
        }
        old_sw_sync.reset();
    }
    return r;
}

static std::shared_ptr<kmt_sync_obj> ext_lookup_sw_sync_locked(VkDevice dev, VkSemaphore sem, bool *out_timeline = nullptr)
{
    auto *m = ext_sem_exports();
    auto it = m->find({ dev, (uint64_t)sem });
    if (it != m->end() && it->second.sw_sync) {
        if (out_timeline) *out_timeline = it->second.is_timeline;
        return it->second.sw_sync;
    }
    return nullptr;
}

static VkResult vk_wrap_get_sem_counter(PFN_vkGetSemaphoreCounterValue fn, VkDevice dev, VkSemaphore sem, uint64_t *pValue)
{
    if (__builtin_expect(dev && sem && sw_sem_bloom.may_match((uint64_t)sem), 0)) {
        std::shared_ptr<kmt_sync_obj> sync;
        {
            tt::SysvScopedLock l(vk_lock);
            sync = ext_lookup_sw_sync_locked(dev, sem);
        }
        if (sync) {
            if (!pValue || !vk_can_write(pValue, sizeof *pValue)) return VK_ERROR_OUT_OF_HOST_MEMORY;
            uint64_t val = tt_kmt_sync_get_value(sync);
            return tt_poke_copy(pValue, &val, sizeof val) ? VK_SUCCESS : VK_ERROR_OUT_OF_HOST_MEMORY;
        }
    }
    return fn ? fn(dev, sem, pValue) : VK_ERROR_EXTENSION_NOT_PRESENT;
}

static VkResult vk_wrap_signal_sem(PFN_vkSignalSemaphore fn, VkDevice dev, const VkSemaphoreSignalInfo *pSignalInfo)
{
    if (__builtin_expect(sw_sem_bloom.any(), 0) && dev && pSignalInfo) {
        VkSemaphoreSignalInfo si;
        if (vk_read_val(pSignalInfo, &si) && si.semaphore && sw_sem_bloom.may_match_unchecked((uint64_t)si.semaphore)) {
            std::shared_ptr<kmt_sync_obj> sync;
            {
                tt::SysvScopedLock l(vk_lock);
                sync = ext_lookup_sw_sync_locked(dev, si.semaphore);
            }
            if (sync) {
                tt_kmt_sync_signal(sync, si.value);
                return VK_SUCCESS;
            }
        }
    }
    return fn ? fn(dev, pSignalInfo) : VK_ERROR_EXTENSION_NOT_PRESENT;
}

static VkResult vk_wrap_wait_sems(PFN_vkWaitSemaphores fn, VkDevice dev, const VkSemaphoreWaitInfo *pWaitInfo, uint64_t timeout)
{
    if (__builtin_expect(sw_sem_bloom.any(), 0) && dev && pWaitInfo) {
        VkSemaphoreWaitInfo wi;
        if (vk_read_val(pWaitInfo, &wi) && wi.semaphoreCount > 0 &&
            vk_can_read_array(wi.pSemaphores, wi.semaphoreCount) &&
            vk_can_read_array(wi.pValues, wi.semaphoreCount)) {
            uint32_t n = wi.semaphoreCount;
            constexpr uint32_t kStack = 8;
            VkSemaphore sems_sbo[kStack];
            std::vector<VkSemaphore> sems_dyn;
            VkSemaphore *sems = sems_sbo;
            size_t sem_bytes = 0;
            if (!tt::checked_mul((size_t)n, sizeof(VkSemaphore), &sem_bytes))
                return VK_ERROR_OUT_OF_HOST_MEMORY;
            if (n > kStack) {
                if (!tt::try_alloc_probe(sem_bytes)) return VK_ERROR_OUT_OF_HOST_MEMORY;
                sems_dyn.resize(n);
                sems = sems_dyn.data();
            }
            if (tt_peek_copy(sems, wi.pSemaphores, sem_bytes)) {
                bool maybe_sw = false;
                for (uint32_t i = 0; i < n; i++) {
                    if (sw_sem_bloom.may_match_unchecked((uint64_t)sems[i])) { maybe_sw = true; break; }
                }
                if (maybe_sw) {
                    uint64_t vals_sbo[kStack];
                    std::vector<uint64_t> vals_dyn;
                    uint64_t *vals = vals_sbo;
                    size_t val_bytes = 0;
                    if (!tt::checked_mul((size_t)n, sizeof(uint64_t), &val_bytes))
                        return VK_ERROR_OUT_OF_HOST_MEMORY;
                    if (n > kStack) {
                        if (!tt::try_alloc_probe(val_bytes)) return VK_ERROR_OUT_OF_HOST_MEMORY;
                        vals_dyn.resize(n);
                        vals = vals_dyn.data();
                    }
                    if (tt_peek_copy(vals, wi.pValues, val_bytes)) {
                        uint8_t is_sw_sbo[kStack] = {};
                        std::vector<uint8_t> is_sw_dyn;
                        uint8_t *is_sw = is_sw_sbo;
                        if (n > kStack) {
                            if (!tt::try_alloc_probe(n)) return VK_ERROR_OUT_OF_HOST_MEMORY;
                            is_sw_dyn.assign(n, 0);
                            is_sw = is_sw_dyn.data();
                        }
                        std::vector<std::shared_ptr<kmt_sync_obj>> sw_syncs;
                        std::vector<uint64_t> sw_vals;
                        if (!tt::try_vec_grow(sw_syncs, n) || !tt::try_vec_grow(sw_vals, n))
                            return VK_ERROR_OUT_OF_HOST_MEMORY;
                        {
                            tt::SysvScopedLock l(vk_lock);
                            for (uint32_t i = 0; i < n; i++) {
                                auto s = ext_lookup_sw_sync_locked(dev, sems[i]);
                                if (s) {
                                    sw_syncs.push_back(std::move(s));
                                    sw_vals.push_back(vals[i]);
                                    is_sw[i] = 1;
                                }
                            }
                        }
                        if (!sw_syncs.empty()) {
                            bool wait_any = (wi.flags & VK_SEMAPHORE_WAIT_ANY_BIT) != 0;
                            if (sw_syncs.size() == n) {
                                int wr = tt_kmt_sync_wait(sw_syncs.data(), sw_vals.data(), (uint32_t)sw_syncs.size(), wait_any, timeout);
                                return wr == 0 ? VK_SUCCESS : (wr == 1 ? VK_TIMEOUT : VK_ERROR_DEVICE_LOST);
                            }
                            VkSemaphore real_sems_sbo[kStack];
                            uint64_t real_vals_sbo[kStack];
                            std::vector<VkSemaphore> real_sems_dyn;
                            std::vector<uint64_t> real_vals_dyn;
                            uint32_t rn = n - (uint32_t)sw_syncs.size();
                            VkSemaphore *real_sems = real_sems_sbo;
                            uint64_t *real_vals = real_vals_sbo;
                            if (rn > kStack) {
                                size_t rb = 0;
                                if (!tt::checked_mul((size_t)rn, sizeof(VkSemaphore) + sizeof(uint64_t), &rb) ||
                                    !tt::try_alloc_probe(rb))
                                    return VK_ERROR_OUT_OF_HOST_MEMORY;
                                real_sems_dyn.resize(rn);
                                real_vals_dyn.resize(rn);
                                real_sems = real_sems_dyn.data();
                                real_vals = real_vals_dyn.data();
                            }
                            uint32_t ri = 0;
                            for (uint32_t i = 0; i < n; i++) {
                                if (!is_sw[i]) { real_sems[ri] = sems[i]; real_vals[ri] = vals[i]; ri++; }
                            }
                            VkSemaphoreWaitInfo rwi = wi;
                            rwi.semaphoreCount = rn;
                            rwi.pSemaphores = real_sems;
                            rwi.pValues = real_vals;
                            struct timespec t0 = {};
                            clock_gettime(CLOCK_MONOTONIC, &t0);
                            auto rem_ns = [&]() -> uint64_t {
                                if (timeout == UINT64_MAX) return UINT64_MAX;
                                struct timespec now = {};
                                clock_gettime(CLOCK_MONOTONIC, &now);
                                uint64_t el = (uint64_t)(now.tv_sec - t0.tv_sec) * 1000000000ull + (uint64_t)(now.tv_nsec - t0.tv_nsec);
                                return el >= timeout ? 0ull : timeout - el;
                            };
                            if (!wait_any) {
                                int wr = tt_kmt_sync_wait(sw_syncs.data(), sw_vals.data(), (uint32_t)sw_syncs.size(), false, timeout);
                                if (wr != 0) return wr == 1 ? VK_TIMEOUT : VK_ERROR_DEVICE_LOST;
                                return fn ? fn(dev, &rwi, rem_ns()) : VK_ERROR_EXTENSION_NOT_PRESENT;
                            }
                            for (;;) {
                                int wr = tt_kmt_sync_wait(sw_syncs.data(), sw_vals.data(), (uint32_t)sw_syncs.size(), true, 0);
                                if (wr == 0) return VK_SUCCESS;
                                if (wr < 0) return VK_ERROR_DEVICE_LOST;
                                VkResult hr = fn ? fn(dev, &rwi, 0) : VK_ERROR_EXTENSION_NOT_PRESENT;
                                if (hr != VK_TIMEOUT) return hr;
                                uint64_t r = rem_ns();
                                if (r == 0) return VK_TIMEOUT;
                                uint64_t slice = r < 1000000ull ? r : 1000000ull;
                                wr = tt_kmt_sync_wait(sw_syncs.data(), sw_vals.data(), (uint32_t)sw_syncs.size(), true, slice);
                                if (wr == 0) return VK_SUCCESS;
                                if (wr < 0) return VK_ERROR_DEVICE_LOST;
                            }
                        }
                    }
                }
            }
        }
    }
    return fn ? fn(dev, pWaitInfo, timeout) : VK_ERROR_EXTENSION_NOT_PRESENT;
}

static VkResult tt_wrap_vkGetSemaphoreCounterValue(VkDevice dev, VkSemaphore sem, uint64_t *pValue)
{ return vk_wrap_get_sem_counter(__atomic_load_n(&host_vkGetSemaphoreCounterValue, __ATOMIC_ACQUIRE), dev, sem, pValue); }
static VkResult tt_wrap_vkGetSemaphoreCounterValueKHR(VkDevice dev, VkSemaphore sem, uint64_t *pValue)
{ return vk_wrap_get_sem_counter(__atomic_load_n(&host_vkGetSemaphoreCounterValueKHR, __ATOMIC_ACQUIRE), dev, sem, pValue); }
static VkResult tt_wrap_vkSignalSemaphore(VkDevice dev, const VkSemaphoreSignalInfo *pSignalInfo)
{ return vk_wrap_signal_sem(__atomic_load_n(&host_vkSignalSemaphore, __ATOMIC_ACQUIRE), dev, pSignalInfo); }
static VkResult tt_wrap_vkSignalSemaphoreKHR(VkDevice dev, const VkSemaphoreSignalInfo *pSignalInfo)
{ return vk_wrap_signal_sem(__atomic_load_n(&host_vkSignalSemaphoreKHR, __ATOMIC_ACQUIRE), dev, pSignalInfo); }
static VkResult tt_wrap_vkWaitSemaphores(VkDevice dev, const VkSemaphoreWaitInfo *pWaitInfo, uint64_t timeout)
{ return vk_wrap_wait_sems(__atomic_load_n(&host_vkWaitSemaphores, __ATOMIC_ACQUIRE), dev, pWaitInfo, timeout); }
static VkResult tt_wrap_vkWaitSemaphoresKHR(VkDevice dev, const VkSemaphoreWaitInfo *pWaitInfo, uint64_t timeout)
{ return vk_wrap_wait_sems(__atomic_load_n(&host_vkWaitSemaphoresKHR, __ATOMIC_ACQUIRE), dev, pWaitInfo, timeout); }

static VKT_WINAPI VkResult tt_vkGetFenceWin32HandleKHR(VkDevice dev, const VkFenceGetWin32HandleInfoKHR_ *info, HANDLE *pHandle)
{
    VkFenceGetWin32HandleInfoKHR_ info_snap;
    if (!dev || !info || !pHandle || !tt_peek_copy(&info_snap, info, sizeof info_snap) || !info_snap.fence)
        return VK_ERROR_INVALID_EXTERNAL_HANDLE;
    VkFence fen = info_snap.fence;
    uint32_t ht = (uint32_t)info_snap.handleType;
    bool is_nt = ext_single_bit_in(ht, WIN32_FENCE_NT_BITS);
    bool is_kmt = ext_single_bit_in(ht, WIN32_FENCE_KMT_BITS);
    if (!is_nt && !is_kmt) return VK_ERROR_INVALID_EXTERNAL_HANDLE;

    ext_win32_dev d = {};
    if (!ext_win32_dev_lookup(dev, &d) || !d.ext_fence_win32 || !d.get_fence_fd) return VK_ERROR_EXTENSION_NOT_PRESENT;

    HANDLE out_h = NULL;
    tt_object *out_hold = nullptr;
    VkResult res = [&]() -> VkResult {
        std::u16string name;
        DWORD access = 0;
        bool inherit = false;
        std::vector<BYTE> sd_raw;
        tt_object *dup_nt = nullptr;
        DWORD dup_acc = 0;
        UINT cached_kmt = 0;
        tt_object *stale_nt = nullptr;
        bool stale_nt_pinned = false;
        VkResult lock_err = VK_SUCCESS;
        UINT probe_imp_kmt = 0;
        bool fallback_nt = false;
        int fallback_fd = -1;
        {
            tt::SysvScopedLock l(vk_lock);
            auto *m = ext_fence_exports();
            auto it = m->find({ dev, (uint64_t)fen });
            uint32_t allowed = it != m->end() ? it->second.export_types : 0u;
            uint32_t imp_allowed = it != m->end() ? it->second.imp_export_types : 0u;
            if (!((allowed | imp_allowed) & ht)) {
                lock_err = VK_ERROR_INVALID_EXTERNAL_HANDLE;
            } else if (!is_nt && it->second.kmt_handle) {
                cached_kmt = it->second.kmt_handle;
            } else if (!is_nt && (imp_allowed & ht) && it->second.imp_kmt_handle) {
                probe_imp_kmt = it->second.imp_kmt_handle;
                if (it->second.imp_fd_keep >= 0) fallback_fd = fcntl(it->second.imp_fd_keep, F_DUPFD_CLOEXEC, 0);
            } else {
                if (is_nt && it->second.nt_obj) {
                    if (tt_object_handle_pin(it->second.nt_obj)) {
                        dup_nt = it->second.nt_obj;
                        dup_acc = it->second.nt_access;
                        inherit = it->second.inherit;
                    } else {
                        stale_nt = it->second.nt_obj;
                        stale_nt_pinned = it->second.nt_obj_pinned;
                        it->second.nt_obj = nullptr;
                        it->second.nt_obj_pinned = false;
                        it->second.nt_access = 0;
                    }
                }
                if (!dup_nt && is_nt && (imp_allowed & ht) && it->second.imp_nt_pin) {
                    if (tt_object_handle_pin(it->second.imp_nt_pin)) {
                        dup_nt = it->second.imp_nt_pin;
                        dup_acc = 0x10000000u; /* GENERIC_ALL */
                        inherit = false;
                    }
                }
                if (!dup_nt && is_nt && (imp_allowed & ht) && it->second.imp_fd_keep >= 0) {
                    fallback_nt = true;
                    fallback_fd = fcntl(it->second.imp_fd_keep, F_DUPFD_CLOEXEC, 0);
                }
                if (!dup_nt && !fallback_nt) {
                    if (!(allowed & ht)) {
                        lock_err = VK_ERROR_INVALID_EXTERNAL_HANDLE;
                    } else {
                        name = it->second.name;
                        access = it->second.access;
                        inherit = it->second.inherit;
                        if (is_nt) sd_raw = it->second.sd_raw;
                    }
                }
            }
        }
        ext_drop_nt_obj(stale_nt, stale_nt_pinned);
        if (lock_err != VK_SUCCESS) return lock_err;
        if (fallback_nt) {
            if (fallback_fd < 0) return VK_ERROR_INVALID_EXTERNAL_HANDLE;
            UINT kmt_h = 0;
            HANDLE h = NULL;
            if (!tt_kmt_export_vk_fence_sd(fallback_fd, true, NULL, 0x10000000u, false, nullptr, 0, &h, &kmt_h, &out_hold))
                return VK_ERROR_OUT_OF_HOST_MEMORY;
            ext_cache_nt_obj(ext_fence_exports(), dev, (uint64_t)fen, h, true);
            out_h = h;
            return VK_SUCCESS;
        }
        if (probe_imp_kmt) {
            int pfd = tt_kmt_dup_vk_fence_fd((HANDLE)(uintptr_t)probe_imp_kmt, NULL, false);
            if (pfd >= 0) {
                close(pfd);
                if (fallback_fd >= 0) close(fallback_fd);
                out_h = (HANDLE)(uintptr_t)probe_imp_kmt;
                return VK_SUCCESS;
            }
            if (fallback_fd < 0) return VK_ERROR_INVALID_EXTERNAL_HANDLE;
            UINT kmt_h = 0;
            HANDLE h = NULL;
            if (!tt_kmt_export_vk_fence_sd(fallback_fd, false, NULL, 0, false, nullptr, 0, &h, &kmt_h))
                return VK_ERROR_OUT_OF_HOST_MEMORY;
            UINT drop_kmt = 0;
            bool erased = false;
            {
                tt::SysvScopedLock l(vk_lock);
                auto *m = ext_fence_exports();
                auto it = m->find({ dev, (uint64_t)fen });
                if (it != m->end()) {
                    if (!it->second.kmt_handle) {
                        ext_imp_kmt_del_locked(ext_fence_imp_kmts(), it->second.imp_kmt_handle, it->first);
                        it->second.kmt_handle = kmt_h;
                        it->second.imp_kmt_handle = 0;
                    } else { h = (HANDLE)(uintptr_t)it->second.kmt_handle; drop_kmt = kmt_h; }
                } else {
                    drop_kmt = kmt_h;
                    erased = true;
                }
            }
            if (drop_kmt) tt_kmt_release_vk_fence_kmt(drop_kmt);
            if (erased) return VK_ERROR_INVALID_EXTERNAL_HANDLE;
            out_h = h;
            return VK_SUCCESS;
        }
        if (cached_kmt) {
            out_h = (HANDLE)(uintptr_t)cached_kmt;
            return VK_SUCCESS;
        }
        if (dup_nt) {
            HANDLE h = ext_alloc_dup_nt(dup_nt, dup_acc, inherit, &out_hold);
            if (!h) return VK_ERROR_OUT_OF_HOST_MEMORY;
            out_h = h;
            return VK_SUCCESS;
        }

        VkFenceGetFdInfoKHR fi = { VK_STRUCTURE_TYPE_FENCE_GET_FD_INFO_KHR, NULL, fen, VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_FD_BIT };
        int fd = -1;
        VkResult r;
        { vk_nosuspend ns; r = d.get_fence_fd(dev, &fi, &fd); }
        if (r != VK_SUCCESS) return r;

        UINT kmt_h = 0;
        HANDLE h = NULL;
        if (!tt_kmt_export_vk_fence_sd(fd, is_nt, name.empty() ? NULL : (const WCHAR *)name.c_str(), access, inherit,
                                       sd_raw.empty() ? nullptr : sd_raw.data(), sd_raw.size(), &h, &kmt_h,
                                       is_nt ? &out_hold : nullptr)) {
            if (is_nt && !name.empty()) {
                tt_object *stale2 = nullptr;
                bool stale2_pinned = false;
                {
                    tt::SysvScopedLock l(vk_lock);
                    auto *m = ext_fence_exports();
                    auto it = m->find({ dev, (uint64_t)fen });
                    if (it != m->end() && it->second.nt_obj) {
                        if (tt_object_handle_pin(it->second.nt_obj)) {
                            dup_nt = it->second.nt_obj;
                            dup_acc = it->second.nt_access;
                            inherit = it->second.inherit;
                        } else {
                            stale2 = it->second.nt_obj;
                            stale2_pinned = it->second.nt_obj_pinned;
                            it->second.nt_obj = nullptr;
                            it->second.nt_obj_pinned = false;
                            it->second.nt_access = 0;
                        }
                    }
                }
                ext_drop_nt_obj(stale2, stale2_pinned);
            }
            if (dup_nt) {
                HANDLE dh = ext_alloc_dup_nt(dup_nt, dup_acc, inherit, &out_hold);
                if (!dh) return VK_ERROR_OUT_OF_HOST_MEMORY;
                out_h = dh;
                return VK_SUCCESS;
            }
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        if (is_nt)
            ext_cache_nt_obj(ext_fence_exports(), dev, (uint64_t)fen, h, name.empty());
        if (!is_nt && kmt_h) {
            UINT drop_dup = 0;
            bool erased = false;
            {
                tt::SysvScopedLock l(vk_lock);
                auto *m = ext_fence_exports();
                auto it = m->find({ dev, (uint64_t)fen });
                if (it == m->end()) {
                    drop_dup = kmt_h;
                    erased = true;
                } else if (it->second.kmt_handle) {
                    drop_dup = kmt_h;
                    h = (HANDLE)(uintptr_t)it->second.kmt_handle;
                } else {
                    it->second.kmt_handle = kmt_h;
                }
            }
            if (drop_dup) tt_kmt_release_vk_fence_kmt(drop_dup);
            if (erased) return VK_ERROR_INVALID_EXTERNAL_HANDLE;
        }
        out_h = h;
        return VK_SUCCESS;
    }();
    if (res != VK_SUCCESS) {
        if (out_hold) tt_object_release(out_hold);
        return res;
    }
    return ext_write_handle_out(pHandle, out_h, out_hold);
}

static VKT_WINAPI VkResult tt_vkImportFenceWin32HandleKHR(VkDevice dev, const VkImportFenceWin32HandleInfoKHR_ *info)
{
    VkImportFenceWin32HandleInfoKHR_ info_snap;
    if (!dev || !info || !tt_peek_copy(&info_snap, info, sizeof info_snap) || !info_snap.fence)
        return VK_ERROR_INVALID_EXTERNAL_HANDLE;
    uint32_t ht = (uint32_t)info_snap.handleType;
    bool is_nt = ext_single_bit_in(ht, WIN32_FENCE_NT_BITS);
    bool is_kmt = ext_single_bit_in(ht, WIN32_FENCE_KMT_BITS);
    if (!is_nt && !is_kmt) return VK_ERROR_INVALID_EXTERNAL_HANDLE;

    ext_win32_dev d = {};
    if (!ext_win32_dev_lookup(dev, &d) || !d.ext_fence_win32 || !d.import_fence_fd) return VK_ERROR_EXTENSION_NOT_PRESENT;

    int fd = tt_kmt_dup_vk_fence_fd(info_snap.handle, info_snap.name, is_nt);
    if (fd < 0) return VK_ERROR_INVALID_EXTERNAL_HANDLE;

    bool permanent = !(info_snap.flags & VK_FENCE_IMPORT_TEMPORARY_BIT);
    int imp_fd_keep = -1;
    tt_object *imp_nt_pin = nullptr;
    if (permanent) {
        if (is_kmt) {
            imp_fd_keep = fcntl(fd, F_DUPFD_CLOEXEC, 0);
        } else if (is_nt) {
            imp_nt_pin = ext_pin_imported_nt(info_snap.handle, info_snap.name);
            if (!imp_nt_pin) imp_fd_keep = fcntl(fd, F_DUPFD_CLOEXEC, 0);
        }
    }

    VkImportFenceFdInfoKHR fi = { VK_STRUCTURE_TYPE_IMPORT_FENCE_FD_INFO_KHR, NULL, info_snap.fence, info_snap.flags,
                                  VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_FD_BIT, fd };
    VkResult r;
    { vk_nosuspend ns; r = d.import_fence_fd(dev, &fi); }
    if (r != VK_SUCCESS) {
        close(fd);
        if (imp_fd_keep >= 0) close(imp_fd_keep);
        if (imp_nt_pin) tt_object_handle_unpin(imp_nt_pin);
        return r;
    }

    if (permanent) {
        UINT old_kmt = 0;
        int old_imp_fd = -1;
        tt_object *old_nt = nullptr;
        bool old_nt_pinned = false;
        tt_object *old_imp_pin = nullptr;
        bool tracked = false;
        {
            tt::SysvScopedLock l(vk_lock);
            auto *m = ext_fence_exports();
            ext_obj_key key{ dev, (uint64_t)info_snap.fence };
            auto it = m->find(key);
            if (it == m->end()) {
                if (tt::try_hash_insert_probe(*m)) {
                    it = m->emplace(key, ext_export_meta{}).first;
                    ext_fence_bloom.add_locked(key.handle);
                    tracked = true;
                }
            } else {
                tracked = true;
            }
            if (tracked) {
                auto &meta = it->second;
                old_kmt = meta.kmt_handle;
                old_imp_fd = meta.imp_fd_keep;
                old_nt = meta.nt_obj;
                old_nt_pinned = meta.nt_obj_pinned;
                old_imp_pin = meta.imp_nt_pin;
                meta.kmt_handle = 0;
                meta.nt_obj = nullptr;
                meta.nt_obj_pinned = false;
                meta.nt_access = 0;
                meta.imp_export_types = ht;
                UINT new_imp_kmt = is_kmt ? (UINT)(uintptr_t)info_snap.handle : 0;
                if (meta.imp_kmt_handle != new_imp_kmt) {
                    ext_imp_kmt_del_locked(ext_fence_imp_kmts(), meta.imp_kmt_handle, key);
                    meta.imp_kmt_handle = new_imp_kmt;
                    ext_imp_kmt_add_locked(ext_fence_imp_kmts(), new_imp_kmt, key);
                }
                meta.imp_fd_keep = imp_fd_keep;
                meta.imp_nt_pin = imp_nt_pin;
                if (old_kmt && ext_transfer_kmt_locked(m, ext_fence_imp_kmts(), old_kmt)) old_kmt = 0;
            }
        }
        if (!tracked) {
            if (imp_fd_keep >= 0) close(imp_fd_keep);
            if (imp_nt_pin) tt_object_handle_unpin(imp_nt_pin);
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        if (old_imp_fd >= 0) close(old_imp_fd);
        ext_drop_nt_obj(old_nt, old_nt_pinned);
        if (old_imp_pin) tt_object_handle_unpin(old_imp_pin);
        if (old_kmt) tt_kmt_release_vk_fence_kmt(old_kmt);
    }
    return r;
}

static __attribute__((noinline)) bool vk_validate_submit_pnext(const void *pNext, bool check_d3d12, bool *need_xlate)
{
    const VkBaseInStructure *slow = (const VkBaseInStructure *)pNext;
    const VkBaseInStructure *fast = slow;
    bool advance_slow = false;
    while (fast) {
        VkBaseInStructure hdr;
        if (!vk_read_val(fast, &hdr)) return false;
        size_t sz = ext_pnext_node_size(hdr.sType);
        if (sz > sizeof hdr && !vk_can_read(fast, sz)) return false;
        if (hdr.sType == VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR ||
            hdr.sType == VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_NV ||
            (check_d3d12 && hdr.sType == VK_STRUCTURE_TYPE_D3D12_FENCE_SUBMIT_INFO_KHR)) {
            *need_xlate = true;
        } else if (hdr.sType == VK_STRUCTURE_TYPE_TIMELINE_SEMAPHORE_SUBMIT_INFO) {
            VkTimelineSemaphoreSubmitInfo tl;
            if (!vk_read_val((const VkTimelineSemaphoreSubmitInfo *)fast, &tl)) return false;
            if ((tl.waitSemaphoreValueCount && tl.pWaitSemaphoreValues &&
                 !vk_can_read_array(tl.pWaitSemaphoreValues, tl.waitSemaphoreValueCount)) ||
                (tl.signalSemaphoreValueCount && tl.pSignalSemaphoreValues &&
                 !vk_can_read_array(tl.pSignalSemaphoreValues, tl.signalSemaphoreValueCount)))
                return false;
        } else if (hdr.sType == VK_STRUCTURE_TYPE_DEVICE_GROUP_SUBMIT_INFO) {
            VkDeviceGroupSubmitInfo dg;
            if (!vk_read_val((const VkDeviceGroupSubmitInfo *)fast, &dg)) return false;
            if (!vk_can_read_array(dg.pWaitSemaphoreDeviceIndices, dg.waitSemaphoreCount) ||
                !vk_can_read_array(dg.pCommandBufferDeviceMasks, dg.commandBufferCount) ||
                !vk_can_read_array(dg.pSignalSemaphoreDeviceIndices, dg.signalSemaphoreCount))
                return false;
        }
        fast = hdr.pNext;
        if (advance_slow && slow) {
            VkBaseInStructure shdr;
            if (!vk_read_val(slow, &shdr)) return false;
            slow = shdr.pNext;
            if (fast && fast == slow) return false;
        }
        advance_slow = !advance_slow;
    }
    return true;
}

static inline bool vk_validate_submits(uint32_t submitCount, const VkSubmitInfo *pSubmits, bool *need_xlate,
                                       bool has_sw = false)
{
    *need_xlate = false;
    if (!submitCount) return true;
    if (!vk_can_read_array(pSubmits, submitCount)) return false;
    for (uint32_t i = 0; i < submitCount; i++) {
        VkSubmitInfo s;
        if (!vk_read_val(&pSubmits[i], &s)) return false;
        if (s.waitSemaphoreCount &&
            (!vk_can_read_array(s.pWaitSemaphores, s.waitSemaphoreCount) ||
             !vk_can_read_array(s.pWaitDstStageMask, s.waitSemaphoreCount)))
            return false;
        if (!vk_can_read_array(s.pCommandBuffers, s.commandBufferCount) ||
            !vk_can_read_array(s.pSignalSemaphores, s.signalSemaphoreCount))
            return false;
        if (__builtin_expect(has_sw && !*need_xlate, 0)) {
            for (uint32_t j = 0; j < s.waitSemaphoreCount; j++) {
                VkSemaphore sem = VK_NULL_HANDLE;
                if (!vk_read_val(&s.pWaitSemaphores[j], &sem)) return false;
                if (sw_sem_bloom.may_match_unchecked((uint64_t)sem)) { *need_xlate = true; break; }
            }
            if (!*need_xlate) {
                for (uint32_t j = 0; j < s.signalSemaphoreCount; j++) {
                    VkSemaphore sem = VK_NULL_HANDLE;
                    if (!vk_read_val(&s.pSignalSemaphores[j], &sem)) return false;
                    if (sw_sem_bloom.may_match_unchecked((uint64_t)sem)) { *need_xlate = true; break; }
                }
            }
        }
        if (__builtin_expect(s.pNext != NULL, 0) &&
            !vk_validate_submit_pnext(s.pNext, true, need_xlate))
            return false;
    }
    return true;
}

static inline bool vk_validate_submits2(uint32_t submitCount, const VkSubmitInfo2 *pSubmits, bool *need_xlate,
                                        bool has_sw = false)
{
    *need_xlate = false;
    if (!submitCount) return true;
    if (!vk_can_read_array(pSubmits, submitCount)) return false;
    for (uint32_t i = 0; i < submitCount; i++) {
        VkSubmitInfo2 s;
        if (!vk_read_val(&pSubmits[i], &s)) return false;
        if (!vk_can_read_array(s.pWaitSemaphoreInfos, s.waitSemaphoreInfoCount) ||
            !vk_can_read_array(s.pCommandBufferInfos, s.commandBufferInfoCount) ||
            !vk_can_read_array(s.pSignalSemaphoreInfos, s.signalSemaphoreInfoCount))
            return false;
        for (uint32_t j = 0; j < s.waitSemaphoreInfoCount; j++) {
            VkSemaphoreSubmitInfo si;
            if (!vk_read_val(&s.pWaitSemaphoreInfos[j], &si) ||
                (__builtin_expect(si.pNext != NULL, 0) && !vk_pnext_readable(si.pNext)))
                return false;
            if (__builtin_expect(has_sw && !*need_xlate && sw_sem_bloom.may_match_unchecked((uint64_t)si.semaphore), 0))
                *need_xlate = true;
        }
        for (uint32_t j = 0; j < s.commandBufferInfoCount; j++) {
            VkCommandBufferSubmitInfo ci;
            if (!vk_read_val(&s.pCommandBufferInfos[j], &ci) ||
                (__builtin_expect(ci.pNext != NULL, 0) && !vk_pnext_readable(ci.pNext)))
                return false;
        }
        for (uint32_t j = 0; j < s.signalSemaphoreInfoCount; j++) {
            VkSemaphoreSubmitInfo si;
            if (!vk_read_val(&s.pSignalSemaphoreInfos[j], &si) ||
                (__builtin_expect(si.pNext != NULL, 0) && !vk_pnext_readable(si.pNext)))
                return false;
            if (__builtin_expect(has_sw && !*need_xlate && sw_sem_bloom.may_match_unchecked((uint64_t)si.semaphore), 0))
                *need_xlate = true;
        }
        if (__builtin_expect(s.pNext != NULL, 0) &&
            !vk_validate_submit_pnext(s.pNext, false, need_xlate))
            return false;
    }
    return true;
}

struct raw_km_acq {
    VkDeviceMemory mem;
    uint64_t key;
    uint32_t timeout_ms;
};
struct raw_km_rel {
    VkDeviceMemory mem;
    uint64_t key;
};
struct submit_km_acq {
    std::shared_ptr<kmt_mutex_obj> km;
    uint64_t key;
    uint32_t timeout_ms;
};
struct submit_km_rel {
    std::shared_ptr<kmt_mutex_obj> km;
    uint64_t key;
};
struct submit_sw_wait {
    std::shared_ptr<kmt_sync_obj> sync;
    uint64_t value;
    bool is_timeline;
};
struct submit_sw_sig {
    std::shared_ptr<kmt_sync_obj> sync;
    uint64_t value;
};

static VkDevice vk_dev_for_queue_locked(VkQueue q, void *key, bool *ambiguous_out)
{
    if (ambiguous_out) *ambiguous_out = false;
    if (q) {
        auto *qm = queue_devs();
        auto it = qm->find(q);
        if (it != qm->end()) return it->second;
    }
    if (!key) return VK_NULL_HANDLE;
    VkDevice found = VK_NULL_HANDLE;
    for (const auto &ld : *live_devs()) {
        if (ld.key == key) {
            if (found != VK_NULL_HANDLE) {
                if (ambiguous_out) *ambiguous_out = true;
                return found;
            }
            found = ld.dev;
        }
    }
    return found;
}

static std::shared_ptr<kmt_mutex_obj> ext_lookup_km_locked(VkDevice dev, void *qkey, bool ambiguous, VkDeviceMemory mem)
{
    auto *m = ext_mem_exports();
    if (dev != VK_NULL_HANDLE) {
        auto it = m->find({ dev, (uint64_t)mem });
        if (it != m->end()) return it->second.keyed_mutex;
        if (!ambiguous) return nullptr;
    }
    for (const auto &kv : *m) {
        if (kv.first.handle == (uint64_t)mem && kv.first.dev && *(void **)kv.first.dev == qkey)
            return kv.second.keyed_mutex;
    }
    return nullptr;
}

static VkResult submit_snapshot_km(const VkWin32KeyedMutexAcquireReleaseInfoKHR_ *km_ptr,
                                   std::vector<raw_km_acq> &acqs, std::vector<raw_km_rel> &rels)
{
    VkWin32KeyedMutexAcquireReleaseInfoKHR_ km;
    if (!vk_read_val(km_ptr, &km)) return VK_ERROR_INVALID_EXTERNAL_HANDLE;
    if (km.acquireCount) {
        size_t b_sync = 0, b_key = 0, b_to = 0;
        if (!km.pAcquireSyncs || !km.pAcquireKeys || !km.pAcquireTimeouts ||
            !tt::checked_mul((size_t)km.acquireCount, sizeof(VkDeviceMemory), &b_sync) ||
            !tt::checked_mul((size_t)km.acquireCount, sizeof(uint64_t), &b_key) ||
            !tt::checked_mul((size_t)km.acquireCount, sizeof(uint32_t), &b_to))
            return VK_ERROR_INVALID_EXTERNAL_HANDLE;
        if (!vk_can_read(km.pAcquireSyncs, b_sync) ||
            !vk_can_read(km.pAcquireKeys, b_key) ||
            !vk_can_read(km.pAcquireTimeouts, b_to))
            return VK_ERROR_INVALID_EXTERNAL_HANDLE;
        size_t need = 0;
        if (!tt::checked_add(acqs.size(), (size_t)km.acquireCount, &need) || !tt::try_vec_grow(acqs, need))
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        for (uint32_t j = 0; j < km.acquireCount; j++) {
            VkDeviceMemory mem = VK_NULL_HANDLE;
            uint64_t key = 0;
            uint32_t to = 0;
            if (!vk_read_val(&km.pAcquireSyncs[j], &mem) ||
                !vk_read_val(&km.pAcquireKeys[j], &key) ||
                !vk_read_val(&km.pAcquireTimeouts[j], &to))
                return VK_ERROR_INVALID_EXTERNAL_HANDLE;
            acqs.push_back({ mem, key, to });
        }
    }
    if (km.releaseCount) {
        size_t b_sync = 0, b_key = 0;
        if (!km.pReleaseSyncs || !km.pReleaseKeys ||
            !tt::checked_mul((size_t)km.releaseCount, sizeof(VkDeviceMemory), &b_sync) ||
            !tt::checked_mul((size_t)km.releaseCount, sizeof(uint64_t), &b_key))
            return VK_ERROR_INVALID_EXTERNAL_HANDLE;
        if (!vk_can_read(km.pReleaseSyncs, b_sync) ||
            !vk_can_read(km.pReleaseKeys, b_key))
            return VK_ERROR_INVALID_EXTERNAL_HANDLE;
        size_t need = 0;
        if (!tt::checked_add(rels.size(), (size_t)km.releaseCount, &need) || !tt::try_vec_grow(rels, need))
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        for (uint32_t j = 0; j < km.releaseCount; j++) {
            VkDeviceMemory mem = VK_NULL_HANDLE;
            uint64_t key = 0;
            if (!vk_read_val(&km.pReleaseSyncs[j], &mem) ||
                !vk_read_val(&km.pReleaseKeys[j], &key))
                return VK_ERROR_INVALID_EXTERNAL_HANDLE;
            rels.push_back({ mem, key });
        }
    }
    return VK_SUCCESS;
}

static VkResult submit_resolve_km_locked(const std::vector<raw_km_acq> &raw_acqs, const std::vector<raw_km_rel> &raw_rels,
                                         std::vector<submit_km_acq> &acqs, std::vector<submit_km_rel> &rels,
                                         VkDevice dev, void *qkey, bool ambiguous)
{
    size_t need_a = 0, need_r = 0;
    if (!tt::checked_add(acqs.size(), raw_acqs.size(), &need_a) || !tt::try_vec_grow(acqs, need_a) ||
        !tt::checked_add(rels.size(), raw_rels.size(), &need_r) || !tt::try_vec_grow(rels, need_r))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    for (const auto &ra : raw_acqs) {
        auto obj = ext_lookup_km_locked(dev, qkey, ambiguous, ra.mem);
        if (!obj) return VK_ERROR_INVALID_EXTERNAL_HANDLE;
        acqs.push_back({ std::move(obj), ra.key, ra.timeout_ms });
    }
    for (const auto &rr : raw_rels) {
        auto obj = ext_lookup_km_locked(dev, qkey, ambiguous, rr.mem);
        if (!obj) return VK_ERROR_INVALID_EXTERNAL_HANDLE;
        rels.push_back({ std::move(obj), rr.key });
    }
    return VK_SUCCESS;
}

static VkResult submit_acquire_kms(const std::vector<submit_km_acq> &acqs)
{
    for (size_t j = 0; j < acqs.size(); j++) {
        int rc = tt_kmt_vk_keyed_mutex_acquire(acqs[j].km, acqs[j].key, acqs[j].timeout_ms);
        if (rc != 0) {
            for (size_t k = j; k > 0; k--)
                tt_kmt_vk_keyed_mutex_release(acqs[k - 1].km, acqs[k - 1].key);
            return rc == 1 ? VK_TIMEOUT : (rc == -2 ? VK_ERROR_UNKNOWN : VK_ERROR_DEVICE_LOST);
        }
    }
    return VK_SUCCESS;
}

static void submit_rollback_kms(const std::vector<submit_km_acq> &acqs)
{
    for (size_t k = acqs.size(); k > 0; k--)
        tt_kmt_vk_keyed_mutex_release(acqs[k - 1].km, acqs[k - 1].key);
}

static void submit_release_kms(const std::vector<submit_km_rel> &rels)
{
    for (const auto &r : rels)
        tt_kmt_vk_keyed_mutex_release(r.km, r.key);
}

/* True when every released mutex was acquired in this same submit (no prior GPU work touched it). */
static bool km_rels_all_acquired(const std::vector<submit_km_acq> &acqs, const std::vector<submit_km_rel> &rels)
{
    for (const auto &r : rels) {
        bool found = false;
        for (const auto &a : acqs) {
            if (a.km == r.km) { found = true; break; }
        }
        if (!found) return false;
    }
    return true;
}

static void submit_signal_sw_syncs(const std::vector<submit_sw_sig> &sigs)
{
    for (const auto &s : sigs)
        tt_kmt_sync_signal(s.sync, s.value);
}

static VkResult submit_wait_sw_syncs(const std::vector<submit_sw_wait> &waits)
{
    for (const auto &w : waits) {
        uint64_t val = w.is_timeline ? w.value : 1ull;
        int wr = tt_kmt_sync_wait(&w.sync, &val, 1, false, UINT64_MAX, !w.is_timeline);
        if (wr != 0) return VK_ERROR_DEVICE_LOST;
    }
    return VK_SUCCESS;
}

static std::shared_ptr<kmt_sync_obj> ext_lookup_sw_sem_q_locked(VkDevice dev, void *qkey, bool ambiguous,
                                                                VkSemaphore sem, bool *out_timeline)
{
    auto *m = ext_sem_exports();
    if (dev != VK_NULL_HANDLE) {
        auto it = m->find({ dev, (uint64_t)sem });
        if (it != m->end() && it->second.sw_sync) {
            if (out_timeline) *out_timeline = it->second.is_timeline;
            return it->second.sw_sync;
        }
        if (!ambiguous) return nullptr;
    }
    for (const auto &kv : *m) {
        if (kv.first.handle != (uint64_t)sem || !kv.second.sw_sync) continue;
        if (!qkey || *(void **)kv.first.dev == qkey) {
            if (out_timeline) *out_timeline = kv.second.is_timeline;
            return kv.second.sw_sync;
        }
    }
    return nullptr;
}

/* A submission that releases keyed mutexes: a thread of its queue waits until the card has finished it and releases them, the
 * submit returns at once. The program may have to signal first what the submission waits for. The queue's submissions end in
 * their order. The next acquire waits for the release (tt_kmt_vk_keyed_mutex_acquire). */
struct km_pending {
    VkFence fence;   /* ours */
    std::vector<submit_km_rel> rels;
    std::vector<submit_sw_sig> sw_sigs;
};
struct km_queue {
    VkQueue q;
    VkDevice dev;
    PFN_vkWaitForFences wait;
    PFN_vkGetFenceStatus status;
    PFN_vkDestroyFence destroy;
    pthread_t th;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    std::deque<km_pending> list;
    uint32_t flushers = 0;        /* tt_vk_km_flush threads inspecting fences outside km_lock */
    uint32_t alive_refs = 1;      /* 1 for km_device_destroyed, +1 per in-flight tt_vk_km_flush token */
    km_queue *next_retired = nullptr;
    bool stop = false;
    VkResult lost = VK_SUCCESS;   /* a wait failed: the answer of the later submits */
};
extern bool tt_process_is_shutting_down(void);
struct KmFlushTok {
    static constexpr size_t kInline = 16;
    km_queue *inline_qs[kInline];
    km_queue **qs = inline_qs;
    size_t n = 0;
    size_t cur = 0;
    KmFlushTok *next_retired = nullptr;
    ~KmFlushTok() { if (qs != inline_qs) free(qs); }
};
static constexpr unsigned KM_TOK_POOL_CAP = 32;
static KmFlushTok *g_km_tok_pool[KM_TOK_POOL_CAP];
static int32_t g_km_tok_pool_n = 0;
static uint32_t g_km_tok_pool_hint = 0;
static KmFlushTok *km_tok_pool_try_pop(void)
{
    if (__atomic_load_n(&g_km_tok_pool_n, __ATOMIC_ACQUIRE) <= 0) return nullptr;
    unsigned start = __atomic_load_n(&g_km_tok_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < KM_TOK_POOL_CAP; i++) {
        unsigned idx = (start + i) & (KM_TOK_POOL_CAP - 1u);
        if (!__atomic_load_n(&g_km_tok_pool[idx], __ATOMIC_RELAXED)) continue;
        tt::NoStop ns;
        if (KmFlushTok *t = __atomic_exchange_n(&g_km_tok_pool[idx], (KmFlushTok *)nullptr, __ATOMIC_ACQ_REL)) {
            __atomic_sub_fetch(&g_km_tok_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_km_tok_pool_hint, idx, __ATOMIC_RELAXED);
            return t;
        }
    }
    return nullptr;
}
static bool km_tok_pool_try_push(KmFlushTok *t)
{
    if (!t || tt_process_is_shutting_down()) return false;
    if (__atomic_load_n(&g_km_tok_pool_n, __ATOMIC_RELAXED) >= (int32_t)KM_TOK_POOL_CAP) return false;
    t->n = 0;
    t->cur = 0;
    t->next_retired = nullptr;
    unsigned start = __atomic_load_n(&g_km_tok_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < KM_TOK_POOL_CAP; i++) {
        unsigned idx = (start + i) & (KM_TOK_POOL_CAP - 1u);
        if (__atomic_load_n(&g_km_tok_pool[idx], __ATOMIC_RELAXED) != nullptr) continue;
        KmFlushTok *exp = nullptr;
        tt::NoStop ns;
        if (__atomic_compare_exchange_n(&g_km_tok_pool[idx], &exp, t, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
            __atomic_add_fetch(&g_km_tok_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_km_tok_pool_hint, idx, __ATOMIC_RELAXED);
            return true;
        }
    }
    return false;
}
static void km_tok_recycle(KmFlushTok *t)
{
    if (!t) return;
    if (t->qs != t->inline_qs) {
        free(t->qs);
        t->qs = t->inline_qs;
    }
    if (!km_tok_pool_try_push(t)) delete t;
}
static km_queue *g_km_queue_retired_head = nullptr;
static KmFlushTok *g_km_tok_retired_head = nullptr;
static void km_drain_retired(void);
TT_RETIRE_DRAIN_HOOK(g_km_drain_hook, km_drain_retired)
static void km_repush_queues(void *p)
{
    auto *list = static_cast<km_queue *>(p);
    if (!list) return;
    km_queue *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    km_queue *h = __atomic_load_n(&g_km_queue_retired_head, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_km_queue_retired_head, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_km_drain_hook);
}
static void km_repush_toks(void *p)
{
    auto *list = static_cast<KmFlushTok *>(p);
    if (!list) return;
    KmFlushTok *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    KmFlushTok *h = __atomic_load_n(&g_km_tok_retired_head, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_km_tok_retired_head, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_km_drain_hook);
}
static void km_drain_retired(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_km_queue_retired_head, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&g_km_tok_retired_head, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_km_drain_hook);
        return;
    }
    tt::UnwindUndo repush_q(nullptr, km_repush_queues, /*at_end=*/true);
    tt::UnwindUndo repush_t(nullptr, km_repush_toks, /*at_end=*/true);
    km_queue *qlist = nullptr;
    KmFlushTok *tlist = nullptr;
    {
        tt::NoSuspend ns;
        qlist = __atomic_exchange_n(&g_km_queue_retired_head, (km_queue *)nullptr, __ATOMIC_ACQ_REL);
        repush_q.held(qlist);
        tlist = __atomic_exchange_n(&g_km_tok_retired_head, (KmFlushTok *)nullptr, __ATOMIC_ACQ_REL);
        repush_t.held(tlist);
    }
    while (qlist) {
        km_queue *cur = qlist;
        {
            tt::NoSuspend ns;
            qlist = cur->next_retired;
            repush_q.held(qlist);
            cur->next_retired = nullptr;
        }
        delete cur;
    }
    repush_q.end();
    while (tlist) {
        KmFlushTok *cur = tlist;
        {
            tt::NoSuspend ns;
            tlist = cur->next_retired;
            repush_t.held(tlist);
            cur->next_retired = nullptr;
        }
        km_tok_recycle(cur);
    }
    repush_t.end();
}
static void km_queue_retire(km_queue *k)
{
    km_queue *h = __atomic_load_n(&g_km_queue_retired_head, __ATOMIC_RELAXED);
    do { k->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_km_queue_retired_head, &h, k, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_km_drain_hook);
}
static void km_tok_retire(KmFlushTok *tok)
{
    KmFlushTok *h = __atomic_load_n(&g_km_tok_retired_head, __ATOMIC_RELAXED);
    do { tok->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_km_tok_retired_head, &h, tok, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_km_drain_hook);
}
static pthread_mutex_t km_lock = PTHREAD_MUTEX_INITIALIZER;   /* the list below and all in it; before a keyed mutex's own lock */
static pthread_cond_t km_done_cv = PTHREAD_COND_INITIALIZER;  /* signaled when a queue's flushers drops to 0 */
static void km_flush_undo(void *p)
{
    auto *tok = static_cast<KmFlushTok *>(p);
    if (!tok) return;
    size_t start = tok->cur, n = tok->n;
    if (start < n) {
        {
            tt::PlainLock l(km_lock);
            bool bcast = false;
            for (size_t i = start; i < n; i++) {
                if (--tok->qs[i]->flushers == 0) bcast = true;
            }
            if (bcast) pthread_cond_broadcast(&km_done_cv);
        }
        for (size_t i = start; i < n; i++) {
            km_queue *k = tok->qs[i];
            if (__atomic_sub_fetch(&k->alive_refs, 1u, __ATOMIC_ACQ_REL) == 0u)
                km_queue_retire(k);
        }
    }
    km_tok_retire(tok);
}
static std::vector<km_queue *> *km_queues(void)
{
    struct tag {};
    return vk_lazy_storage<std::vector<km_queue *>, tag>::get();
}
static void *km_releaser(void *p)
{
    km_queue *k = (km_queue *)p;
    pthread_mutex_lock(&km_lock);
    for (;;) {
        while (k->list.empty() && !k->stop) pthread_cond_wait(&k->cv, &km_lock);
        if (k->list.empty()) break;
        VkFence f = k->list.front().fence;
        VkResult r;
        do {   /* in pieces: a device may be destroyed with a submission that never ends */
            pthread_mutex_unlock(&km_lock);
            r = k->wait(k->dev, 1, &f, VK_TRUE, 100000000ull);
            pthread_mutex_lock(&km_lock);
        } while (r == VK_TIMEOUT && !k->stop);
        if (r == VK_ERROR_DEVICE_LOST) k->lost = r;   /* no memory passes */
        submit_release_kms(k->list.front().rels);   /* (none left if tt_vk_km_flush was first) */
        k->list.front().rels.clear();
        submit_signal_sw_syncs(k->list.front().sw_sigs);
        k->list.front().sw_sigs.clear();
        while (k->flushers > 0) pthread_cond_wait(&km_done_cv, &km_lock);
        k->list.pop_front();
        pthread_mutex_unlock(&km_lock);
        k->destroy(k->dev, f, NULL);
        pthread_mutex_lock(&km_lock);
    }
    pthread_mutex_unlock(&km_lock);
    return nullptr;
}
static km_queue *km_queue_find_locked(VkQueue q, VkDevice dev)
{
    for (km_queue *k : *km_queues()) if (k->q == q && k->dev == dev) return k;
    return nullptr;
}
/* the releases whose submissions have ended happen now: a program that waited for its fence finds the mutex free at once */
void tt_vk_km_flush(void)
{
    size_t need = 0;
    {
        tt::SysvScopedLock l(km_lock);
        for (km_queue *k : *km_queues()) {
            if (k->stop) continue;
            for (const km_pending &e : k->list) {
                if (!e.rels.empty() || !e.sw_sigs.empty()) { need++; break; }
            }
        }
    }
    if (!need) return;
    km_drain_retired();
    tt::UnwindUndo flush_undo((void *)nullptr, km_flush_undo, /*at_end=*/true);
    KmFlushTok *tok = nullptr;
    {
        tt::NoStop ns;
        tok = km_tok_pool_try_pop();
        if (!tok) tok = new (std::nothrow) KmFlushTok();
        if (tok) {
            tok->qs = tok->inline_qs;
            tok->n = 0;
            tok->cur = 0;
            tok->next_retired = nullptr;
            flush_undo.held(tok);
        }
    }
    if (!tok) return;
    size_t cap = KmFlushTok::kInline;
    if (need > cap) {
        auto *ext = (km_queue **)malloc(need * sizeof(km_queue *));
        if (ext) {
            tt::NoStop ns;
            tok->qs = ext;
            cap = need;
        }
    }
    for (;;) {
        size_t qn = 0;
        {
            tt::SysvScopedLock l(km_lock);
            for (km_queue *k : *km_queues()) {
                if (k->stop) continue;
                bool has_work = false;
                for (const km_pending &e : k->list) {
                    if (!e.rels.empty() || !e.sw_sigs.empty()) { has_work = true; break; }
                }
                if (has_work) qn++;
            }
            if (qn <= cap) {
                size_t idx = 0;
                for (km_queue *k : *km_queues()) {
                    if (k->stop) continue;
                    bool has_work = false;
                    for (const km_pending &e : k->list) {
                        if (!e.rels.empty() || !e.sw_sigs.empty()) { has_work = true; break; }
                    }
                    if (!has_work) continue;
                    tok->qs[idx++] = k;
                    k->flushers++;
                    __atomic_add_fetch(&k->alive_refs, 1u, __ATOMIC_RELAXED);
                }
                tok->n = idx;
                tok->cur = 0;
                break;
            }
        }
        auto *ext = (km_queue **)malloc(qn * sizeof(km_queue *));
        if (!ext) {
            /* OOM growing external array: flush up to cap queues cleanly. */
            tt::SysvScopedLock l(km_lock);
            size_t idx = 0;
            for (km_queue *k : *km_queues()) {
                if (k->stop || idx >= cap) continue;
                bool has_work = false;
                for (const km_pending &e : k->list) {
                    if (!e.rels.empty() || !e.sw_sigs.empty()) { has_work = true; break; }
                }
                if (!has_work) continue;
                tok->qs[idx++] = k;
                k->flushers++;
                __atomic_add_fetch(&k->alive_refs, 1u, __ATOMIC_RELAXED);
            }
            tok->n = idx;
            tok->cur = 0;
            break;
        }
        km_queue **old_qs = nullptr;
        {
            tt::NoStop ns;
            if (tok->qs != tok->inline_qs) old_qs = tok->qs;
            tok->qs = ext;
            cap = qn;
        }
        if (old_qs) free(old_qs);
    }
    auto release_tok = [&]() {
        km_queue **old_qs = nullptr;
        bool pushed = false;
        {
            tt::NoStop ns;
            flush_undo.end();
            if (tok->qs != tok->inline_qs) {
                old_qs = tok->qs;
                tok->qs = tok->inline_qs;
            }
            pushed = km_tok_pool_try_push(tok);
        }
        if (old_qs) free(old_qs);
        if (!pushed) delete tok;
    };
    if (!tok->n) { release_tok(); return; }
    constexpr size_t kFStack = 16;
    VkFence f_sbo[kFStack];
    std::vector<VkFence> f_dyn;
    for (size_t qi = 0; qi < tok->n; qi++) {
        km_queue *k = tok->qs[qi];
        size_t fn = 0;
        f_dyn.clear();
        {
            tt::SysvScopedLock l(km_lock);
            size_t last_work = 0;
            for (size_t i = 0; i < k->list.size(); i++) {
                if (!k->list[i].rels.empty() || !k->list[i].sw_sigs.empty()) last_work = i + 1u;
            }
            for (size_t i = 0; i < last_work; i++) {
                if (fn < kFStack) f_sbo[fn++] = k->list[i].fence;
                else if (tt::try_vec_grow(f_dyn, f_dyn.size() + 1u)) { f_dyn.push_back(k->list[i].fence); fn++; }
                else break;
            }
        }
        size_t done = 0;
        {
            vk_nosuspend ns;
            for (; done < fn; done++) {
                VkFence f = done < kFStack ? f_sbo[done] : f_dyn[done - kFStack];
                if (k->status(k->dev, f) != VK_SUCCESS) break;
            }
        }
        bool free_k = false;
        {
            tt::SysvScopedLock l(km_lock);
            if (done) {
                size_t j = 0;
                for (km_pending &e : k->list) {
                    if (j >= done) break;
                    VkFence f = j < kFStack ? f_sbo[j] : f_dyn[j - kFStack];
                    if (e.fence == f) {
                        submit_release_kms(e.rels);
                        e.rels.clear();
                        submit_signal_sw_syncs(e.sw_sigs);
                        e.sw_sigs.clear();
                        j++;
                    }
                }
            }
            if (--k->flushers == 0) pthread_cond_broadcast(&km_done_cv);
            tok->cur = qi + 1u;
            free_k = (__atomic_sub_fetch(&k->alive_refs, 1u, __ATOMIC_ACQ_REL) == 0u);
        }
        if (free_k) delete k;
    }
    release_tok();
    km_drain_retired();
}
static VkResult km_queue_lost(VkQueue q)
{
    tt::SysvScopedLock l(km_lock);
    for (km_queue *k : *km_queues()) if (k->q == q) return k->lost;
    return VK_SUCCESS;
}
static void km_device_destroyed(VkDevice dev)
{
    {
        tt::SysvScopedLock l(km_lock);
        for (km_queue *k : *km_queues()) {
            if (k->dev == dev) {
                k->stop = true;
                pthread_cond_signal(&k->cv);
            }
        }
    }
    for (;;) {
        km_queue *k = nullptr;
        {
            tt::SysvScopedLock l(km_lock);
            for (;;) {
                auto *v = km_queues();
                bool waited = false;
                for (size_t i = 0; i < v->size(); i++) {
                    km_queue *c = (*v)[i];
                    if (c->dev != dev) continue;
                    c->stop = true;
                    pthread_cond_signal(&c->cv);
                    if (c->flushers > 0) {
                        if (tt_process_only_exiter()) continue;
                        tt_cond_wait_look(&km_done_cv, &km_lock);
                        waited = true;
                        break;
                    }
                    k = c;
                    (*v)[i] = v->back();
                    v->pop_back();
                    break;
                }
                if (!waited) break;
            }
        }
        if (!k) break;
        pthread_join(k->th, nullptr);
        if (__atomic_sub_fetch(&k->alive_refs, 1u, __ATOMIC_ACQ_REL) == 0u)
            delete k;
        km_drain_retired();
    }
}
/* rels are released when the queue has finished what was submitted. f: a fence of ours that ends with it, or NULL.
 * Without a device, fence or thread this waits here. */
static VkResult km_release_when_done(VkQueue q, VkDevice dev, VkFence f, PFN_vkQueueSubmit real1, PFN_vkQueueSubmit2 real2,
                                     std::vector<submit_km_rel> &rels, std::vector<submit_sw_sig> &sw_sigs)
{
    PFN_vkCreateFence cf = __atomic_load_n(&tt_real_vkCreateFence, __ATOMIC_ACQUIRE);
    PFN_vkWaitForFences wf = __atomic_load_n(&tt_real_vkWaitForFences, __ATOMIC_ACQUIRE);
    PFN_vkGetFenceStatus gs = __atomic_load_n(&tt_real_vkGetFenceStatus, __ATOMIC_ACQUIRE);
    PFN_vkDestroyFence df = __atomic_load_n(&tt_real_vkDestroyFence, __ATOMIC_ACQUIRE);
    if (!f && dev && cf && wf && gs && df) {   /* the program's own fence was needed for the submission: one more for us */
        VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
        vk_nosuspend ns;
        if (cf(dev, &fci, NULL, &f) != VK_SUCCESS) f = VK_NULL_HANDLE;
        if (f && (real2 ? real2(q, 0, NULL, f) : real1(q, 0, NULL, f)) != VK_SUCCESS) { df(dev, f, NULL); f = VK_NULL_HANDLE; }
    }
    VkResult r = VK_SUCCESS;
    if (f && wf && gs && df) {
        bool enqueued = false;
        km_queue *drop_cand = nullptr;
        {
            km_queue *k = nullptr;
            {
                tt::SysvScopedLock l(km_lock);
                k = km_queue_find_locked(q, dev);
                if (k && tt::try_deque_push_ok(k->list)) {
                    for (const auto &m : rels) tt_kmt_vk_keyed_mutex_releasing(m.km);
                    k->list.push_back({ f, std::move(rels), std::move(sw_sigs) });
                    pthread_cond_signal(&k->cv);
                    enqueued = true;
                }
            }
            if (!enqueued && !k) {
                constexpr size_t km_chunk = sizeof(km_pending) > 512u ? sizeof(km_pending) : 512u;
                km_queue *cand = tt::try_alloc_probe(sizeof(km_queue) + km_chunk + 16u * sizeof(void *))
                    ? new (std::nothrow) km_queue{ .q = q, .dev = dev, .wait = wf, .status = gs, .destroy = df, .th = {} }
                    : nullptr;
                if (cand) {
                    sigset_t all, old;
                    sigfillset(&all);
                    pthread_sigmask(SIG_SETMASK, &all, &old);   /* process-directed signals go to Windows threads */
                    int e = pthread_create(&cand->th, nullptr, km_releaser, cand);
                    pthread_sigmask(SIG_SETMASK, &old, nullptr);
                    if (e) { delete cand; cand = nullptr; }
                }
                tt::SysvScopedLock l(km_lock);
                k = km_queue_find_locked(q, dev);
                if (cand) {
                    if (!k && tt::try_vec_grow(*km_queues(), km_queues()->size() + 1u)) {
                        km_queues()->push_back(cand);
                        k = cand;
                    } else {
                        cand->stop = true;
                        pthread_cond_signal(&cand->cv);
                        drop_cand = cand;
                    }
                }
                if (k && tt::try_deque_push_ok(k->list)) {
                    for (const auto &m : rels) tt_kmt_vk_keyed_mutex_releasing(m.km);
                    k->list.push_back({ f, std::move(rels), std::move(sw_sigs) });
                    pthread_cond_signal(&k->cv);
                    enqueued = true;
                }
            }
        }
        if (drop_cand) { pthread_join(drop_cand->th, nullptr); delete drop_cand; }
        if (enqueued) return VK_SUCCESS;
        r = wf(dev, 1, &f, VK_TRUE, UINT64_MAX);
        { vk_nosuspend ns; df(dev, f, NULL); }
    } else if (PFN_vkQueueWaitIdle qwi = __atomic_load_n(&tt_real_vkQueueWaitIdle, __ATOMIC_ACQUIRE)) {
        r = qwi(q);
    }
    submit_release_kms(rels);
    submit_signal_sw_syncs(sw_sigs);
    return r;
}

static __attribute__((noinline)) VkResult vk_queue_submit_win32_slow(
    PFN_vkQueueSubmit real_fn, VkQueue q, uint32_t submitCount, const VkSubmitInfo *pSubmits, VkFence fence)
{
    size_t sbytes = 0;
    if (submitCount && (!pSubmits || !tt::checked_mul((size_t)submitCount, sizeof(VkSubmitInfo), &sbytes) ||
                        !vk_can_read(pSubmits, sbytes)))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    void *qkey = NULL;
    if (q && !vk_read_val((void *const *)q, &qkey)) return VK_ERROR_DEVICE_LOST;
    constexpr uint32_t kSubStack = 4;
    VkSubmitInfo subs_sbo[kSubStack];
    std::vector<VkSubmitInfo> subs_dyn;
    VkSubmitInfo *subs = subs_sbo;
    VkTimelineSemaphoreSubmitInfo *sub_tl_sbo[kSubStack] = {};
    std::vector<VkTimelineSemaphoreSubmitInfo *> sub_tl_dyn;
    VkTimelineSemaphoreSubmitInfo **sub_tl = sub_tl_sbo;
    if (submitCount > kSubStack) {
        size_t vec_bytes = 0;
        const size_t per_sub = sizeof(VkSubmitInfo) + sizeof(VkTimelineSemaphoreSubmitInfo *);
        if (!tt::checked_mul((size_t)submitCount, per_sub, &vec_bytes) || !tt::try_alloc_probe(vec_bytes))
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        subs_dyn.resize(submitCount);
        sub_tl_dyn.assign(submitCount, nullptr);
        subs = subs_dyn.data();
        sub_tl = sub_tl_dyn.data();
    }
    if (sbytes && !tt_peek_copy(subs, pSubmits, sbytes)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    std::optional<std::deque<std::vector<char>>> bufs;
    std::optional<std::deque<VkTimelineSemaphoreSubmitInfo>> tl_infos;
    std::vector<std::vector<raw_km_acq>> raw_acqs;
    std::vector<std::vector<raw_km_rel>> raw_rels;
    std::vector<std::vector<submit_km_acq>> per_acqs;
    std::vector<std::vector<submit_km_rel>> per_rels;
    std::vector<std::vector<submit_sw_wait>> per_sw_waits;
    std::vector<std::vector<submit_sw_sig>> per_sw_sigs;
    std::vector<std::vector<VkSemaphore>> kept_wait_sems, kept_sig_sems;
    std::vector<std::vector<VkPipelineStageFlags>> kept_wait_stages;
    std::vector<std::vector<uint64_t>> kept_wait_vals, kept_sig_vals;
    bool any_km = false, any_sw = false, any_sems = false;
    bool has_sw_global = sw_sem_bloom.any();
    VkDevice dev = VK_NULL_HANDLE;
    bool ambiguous = false;

    for (uint32_t i = 0; i < submitCount; i++) {
        bool sub_has_sems = subs[i].waitSemaphoreCount != 0 || subs[i].signalSemaphoreCount != 0;
        if (sub_has_sems) any_sems = true;
        if (subs[i].pNext && !vk_pnext_readable(subs[i].pNext)) return VK_ERROR_INVALID_EXTERNAL_HANDLE;
        int last_mod = -1, idx = 0;
        const void *orig_next = subs[i].pNext;
        for (const VkBaseInStructure *s = (const VkBaseInStructure *)orig_next; s; idx++) {
            VkBaseInStructure hdr;
            if (!vk_read_val(s, &hdr)) return VK_ERROR_INVALID_EXTERNAL_HANDLE;
            if (hdr.sType == VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR ||
                hdr.sType == VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_NV ||
                hdr.sType == VK_STRUCTURE_TYPE_D3D12_FENCE_SUBMIT_INFO_KHR ||
                (has_sw_global && sub_has_sems && hdr.sType == VK_STRUCTURE_TYPE_TIMELINE_SEMAPHORE_SUBMIT_INFO))
                last_mod = idx;
            s = hdr.pNext;
        }
        if (last_mod < 0) continue;
        subs[i].pNext = NULL;
        const void **tail = &subs[i].pNext;
        const void *after_last = NULL;
        int k = 0;
        for (const VkBaseInStructure *s = (const VkBaseInStructure *)orig_next; s && k <= last_mod; k++) {
            VkBaseInStructure hdr;
            if (!vk_read_val(s, &hdr)) return VK_ERROR_INVALID_EXTERNAL_HANDLE;
            if (k == last_mod) after_last = hdr.pNext;
            if (hdr.sType == VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR ||
                hdr.sType == VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_NV) {
                if (raw_acqs.empty()) {
                    size_t kb = 0;
                    if (!tt::checked_mul((size_t)submitCount, sizeof(std::vector<raw_km_acq>) + sizeof(std::vector<raw_km_rel>), &kb) ||
                        !tt::try_alloc_probe(kb))
                        return VK_ERROR_OUT_OF_HOST_MEMORY;
                    raw_acqs.resize(submitCount);
                    raw_rels.resize(submitCount);
                }
                VkResult cr = submit_snapshot_km((const VkWin32KeyedMutexAcquireReleaseInfoKHR_ *)s, raw_acqs[i], raw_rels[i]);
                if (cr != VK_SUCCESS) return cr;
                if (!raw_acqs[i].empty() || !raw_rels[i].empty()) any_km = true;
            } else if (hdr.sType == VK_STRUCTURE_TYPE_D3D12_FENCE_SUBMIT_INFO_KHR) {
                VkD3D12FenceSubmitInfoKHR_ d12;
                if (!vk_read_val((const VkD3D12FenceSubmitInfoKHR_ *)s, &d12)) return VK_ERROR_INVALID_EXTERNAL_HANDLE;
                if ((d12.waitSemaphoreValuesCount && d12.pWaitSemaphoreValues &&
                     !vk_can_read_array(d12.pWaitSemaphoreValues, d12.waitSemaphoreValuesCount)) ||
                    (d12.signalSemaphoreValuesCount && d12.pSignalSemaphoreValues &&
                     !vk_can_read_array(d12.pSignalSemaphoreValues, d12.signalSemaphoreValuesCount)))
                    return VK_ERROR_INVALID_EXTERNAL_HANDLE;
                VkTimelineSemaphoreSubmitInfo tl = {
                    VK_STRUCTURE_TYPE_TIMELINE_SEMAPHORE_SUBMIT_INFO, NULL,
                    d12.waitSemaphoreValuesCount, d12.pWaitSemaphoreValues,
                    d12.signalSemaphoreValuesCount, d12.pSignalSemaphoreValues
                };
                if (!vk_try_opt_deque_init(tl_infos) || !tt::try_deque_push_ok(*tl_infos))
                    return VK_ERROR_OUT_OF_HOST_MEMORY;
                tl_infos->push_back(tl);
                auto &stored = tl_infos->back();
                sub_tl[i] = &stored;
                *tail = &stored; tail = &stored.pNext;
            } else if (has_sw_global && sub_has_sems && hdr.sType == VK_STRUCTURE_TYPE_TIMELINE_SEMAPHORE_SUBMIT_INFO) {
                VkTimelineSemaphoreSubmitInfo tl;
                if (!vk_read_val((const VkTimelineSemaphoreSubmitInfo *)s, &tl)) return VK_ERROR_INVALID_EXTERNAL_HANDLE;
                if ((tl.waitSemaphoreValueCount && tl.pWaitSemaphoreValues &&
                     !vk_can_read_array(tl.pWaitSemaphoreValues, tl.waitSemaphoreValueCount)) ||
                    (tl.signalSemaphoreValueCount && tl.pSignalSemaphoreValues &&
                     !vk_can_read_array(tl.pSignalSemaphoreValues, tl.signalSemaphoreValueCount)))
                    return VK_ERROR_INVALID_EXTERNAL_HANDLE;
                tl.pNext = NULL;
                if (!vk_try_opt_deque_init(tl_infos) || !tt::try_deque_push_ok(*tl_infos))
                    return VK_ERROR_OUT_OF_HOST_MEMORY;
                tl_infos->push_back(tl);
                auto &stored = tl_infos->back();
                sub_tl[i] = &stored;
                *tail = &stored; tail = &stored.pNext;
            } else {
                if (!vk_try_opt_deque_init(bufs)) return VK_ERROR_OUT_OF_HOST_MEMORY;
                if (!ext_append_cloned_pnext(s, *bufs, &tail)) return VK_ERROR_INVALID_EXTERNAL_HANDLE;
            }
            s = hdr.pNext;
        }
        *tail = after_last;
    }

    struct raw_sub_sems {
        std::vector<VkSemaphore> ws, ss;
        std::vector<VkPipelineStageFlags> stg;
        std::vector<uint64_t> wv, sv;
    };
    std::vector<raw_sub_sems> raw_sems;
    bool any_sw_cand = false;
    if (has_sw_global && any_sems) {
        size_t rs_bytes = 0;
        if (!tt::checked_mul((size_t)submitCount, sizeof(raw_sub_sems), &rs_bytes) || !tt::try_alloc_probe(rs_bytes))
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        raw_sems.resize(submitCount);
        for (uint32_t i = 0; i < submitCount; i++) {
            VkTimelineSemaphoreSubmitInfo *tl = sub_tl[i];
            if (subs[i].waitSemaphoreCount) {
                uint32_t wn = subs[i].waitSemaphoreCount;
                size_t wb = 0;
                if (!vk_can_read_array(subs[i].pWaitSemaphores, wn) ||
                    !vk_can_read_array(subs[i].pWaitDstStageMask, wn) ||
                    !tt::checked_mul((size_t)wn, sizeof(VkSemaphore) + sizeof(VkPipelineStageFlags), &wb) ||
                    !tt::try_alloc_probe(wb))
                    return VK_ERROR_OUT_OF_HOST_MEMORY;
                raw_sems[i].ws.resize(wn);
                raw_sems[i].stg.resize(wn);
                if (!tt_peek_copy(raw_sems[i].ws.data(), subs[i].pWaitSemaphores, (size_t)wn * sizeof(VkSemaphore)) ||
                    !tt_peek_copy(raw_sems[i].stg.data(), subs[i].pWaitDstStageMask, (size_t)wn * sizeof(VkPipelineStageFlags)))
                    return VK_ERROR_OUT_OF_HOST_MEMORY;
                for (VkSemaphore sem : raw_sems[i].ws)
                    if (sw_sem_bloom.may_match_unchecked((uint64_t)sem)) { any_sw_cand = true; break; }
                if (tl && tl->waitSemaphoreValueCount && tl->pWaitSemaphoreValues) {
                    uint32_t vn = tl->waitSemaphoreValueCount;
                    size_t vb = 0;
                    if (!vk_can_read_array(tl->pWaitSemaphoreValues, vn) ||
                        !tt::checked_mul((size_t)vn, sizeof(uint64_t), &vb) || !tt::try_alloc_probe(vb))
                        return VK_ERROR_OUT_OF_HOST_MEMORY;
                    raw_sems[i].wv.resize(vn);
                    if (!tt_peek_copy(raw_sems[i].wv.data(), tl->pWaitSemaphoreValues, vb))
                        return VK_ERROR_OUT_OF_HOST_MEMORY;
                }
            }
            if (subs[i].signalSemaphoreCount) {
                uint32_t sn = subs[i].signalSemaphoreCount;
                size_t sb = 0;
                if (!vk_can_read_array(subs[i].pSignalSemaphores, sn) ||
                    !tt::checked_mul((size_t)sn, sizeof(VkSemaphore), &sb) || !tt::try_alloc_probe(sb))
                    return VK_ERROR_OUT_OF_HOST_MEMORY;
                raw_sems[i].ss.resize(sn);
                if (!tt_peek_copy(raw_sems[i].ss.data(), subs[i].pSignalSemaphores, sb))
                    return VK_ERROR_OUT_OF_HOST_MEMORY;
                if (!any_sw_cand) {
                    for (VkSemaphore sem : raw_sems[i].ss)
                        if (sw_sem_bloom.may_match_unchecked((uint64_t)sem)) { any_sw_cand = true; break; }
                }
                if (tl && tl->signalSemaphoreValueCount && tl->pSignalSemaphoreValues) {
                    uint32_t vn = tl->signalSemaphoreValueCount;
                    size_t vb = 0;
                    if (!vk_can_read_array(tl->pSignalSemaphoreValues, vn) ||
                        !tt::checked_mul((size_t)vn, sizeof(uint64_t), &vb) || !tt::try_alloc_probe(vb))
                        return VK_ERROR_OUT_OF_HOST_MEMORY;
                    raw_sems[i].sv.resize(vn);
                    if (!tt_peek_copy(raw_sems[i].sv.data(), tl->pSignalSemaphoreValues, vb))
                        return VK_ERROR_OUT_OF_HOST_MEMORY;
                }
            }
        }
    }

    if (any_km) {
        size_t pb = 0;
        if (!tt::checked_mul((size_t)submitCount, sizeof(std::vector<submit_km_acq>) + sizeof(std::vector<submit_km_rel>), &pb) ||
            !tt::try_alloc_probe(pb))
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        per_acqs.resize(submitCount);
        per_rels.resize(submitCount);
    }

    if (any_km || any_sw_cand) {
        tt::SysvScopedLock l(vk_lock);
        dev = vk_dev_for_queue_locked(q, qkey, &ambiguous);
        if (any_km) {
            for (uint32_t i = 0; i < submitCount; i++) {
                if (raw_acqs[i].empty() && raw_rels[i].empty()) continue;
                VkResult cr = submit_resolve_km_locked(raw_acqs[i], raw_rels[i], per_acqs[i], per_rels[i], dev, qkey, ambiguous);
                if (cr != VK_SUCCESS) return cr;
            }
        }
        if (any_sw_cand) {
            for (uint32_t i = 0; i < submitCount; i++) {
                VkTimelineSemaphoreSubmitInfo *tl = sub_tl[i];
                if (!raw_sems[i].ws.empty()) {
                    const auto &ws = raw_sems[i].ws;
                    const auto &stg = raw_sems[i].stg;
                    const auto &wv = raw_sems[i].wv;
                    bool sub_has_sw = false;
                    std::vector<VkSemaphore> kws;
                    std::vector<VkPipelineStageFlags> kstg;
                    std::vector<uint64_t> kwv;
                    for (size_t j = 0; j < ws.size(); j++) {
                        bool is_tl = false;
                        auto sw = ext_lookup_sw_sem_q_locked(dev, qkey, ambiguous, ws[j], &is_tl);
                        uint64_t v = j < wv.size() ? wv[j] : 1ull;
                        if (sw) {
                            if (!sub_has_sw) {
                                sub_has_sw = true;
                                if (per_sw_waits.empty()) {
                                    if (!tt::try_vec_grow(per_sw_waits, submitCount))
                                        return VK_ERROR_OUT_OF_HOST_MEMORY;
                                    per_sw_waits.resize(submitCount);
                                }
                                if (!tt::try_vec_grow(kws, ws.size()) ||
                                    !tt::try_vec_grow(kstg, stg.size()) ||
                                    (!wv.empty() && !tt::try_vec_grow(kwv, ws.size())))
                                    return VK_ERROR_OUT_OF_HOST_MEMORY;
                                for (size_t p = 0; p < j; p++) {
                                    kws.push_back(ws[p]);
                                    kstg.push_back(stg[p]);
                                    if (!wv.empty()) kwv.push_back(p < wv.size() ? wv[p] : 1ull);
                                }
                            }
                            if (!tt::try_vec_grow(per_sw_waits[i], per_sw_waits[i].size() + 1u))
                                return VK_ERROR_OUT_OF_HOST_MEMORY;
                            per_sw_waits[i].push_back({ std::move(sw), is_tl ? v : 1ull, is_tl });
                        } else if (sub_has_sw) {
                            kws.push_back(ws[j]);
                            kstg.push_back(stg[j]);
                            if (!wv.empty()) kwv.push_back(v);
                        }
                    }
                    if (sub_has_sw) {
                        any_sw = true;
                        if (kept_wait_sems.empty() && !tt::try_vec_grow(kept_wait_sems, submitCount))
                            return VK_ERROR_OUT_OF_HOST_MEMORY;
                        if (kept_wait_stages.empty() && !tt::try_vec_grow(kept_wait_stages, submitCount))
                            return VK_ERROR_OUT_OF_HOST_MEMORY;
                        kept_wait_sems.push_back(std::move(kws));
                        kept_wait_stages.push_back(std::move(kstg));
                        subs[i].waitSemaphoreCount = (uint32_t)kept_wait_sems.back().size();
                        subs[i].pWaitSemaphores = kept_wait_sems.back().empty() ? NULL : kept_wait_sems.back().data();
                        subs[i].pWaitDstStageMask = kept_wait_stages.back().empty() ? NULL : kept_wait_stages.back().data();
                        if (tl) {
                            if (kept_wait_vals.empty() && !tt::try_vec_grow(kept_wait_vals, submitCount))
                                return VK_ERROR_OUT_OF_HOST_MEMORY;
                            kept_wait_vals.push_back(std::move(kwv));
                            tl->waitSemaphoreValueCount = (uint32_t)kept_wait_vals.back().size();
                            tl->pWaitSemaphoreValues = kept_wait_vals.back().empty() ? NULL : kept_wait_vals.back().data();
                        }
                    }
                }
                if (!raw_sems[i].ss.empty()) {
                    const auto &ss = raw_sems[i].ss;
                    const auto &sv = raw_sems[i].sv;
                    bool sub_has_sw = false;
                    std::vector<VkSemaphore> kss;
                    std::vector<uint64_t> ksv;
                    for (size_t j = 0; j < ss.size(); j++) {
                        bool is_tl = false;
                        auto sw = ext_lookup_sw_sem_q_locked(dev, qkey, ambiguous, ss[j], &is_tl);
                        uint64_t v = j < sv.size() ? sv[j] : 1ull;
                        if (sw) {
                            if (!sub_has_sw) {
                                sub_has_sw = true;
                                if (per_sw_sigs.empty()) {
                                    if (!tt::try_vec_grow(per_sw_sigs, submitCount))
                                        return VK_ERROR_OUT_OF_HOST_MEMORY;
                                    per_sw_sigs.resize(submitCount);
                                }
                                if (!tt::try_vec_grow(kss, ss.size()) ||
                                    (!sv.empty() && !tt::try_vec_grow(ksv, ss.size())))
                                    return VK_ERROR_OUT_OF_HOST_MEMORY;
                                for (size_t p = 0; p < j; p++) {
                                    kss.push_back(ss[p]);
                                    if (!sv.empty()) ksv.push_back(p < sv.size() ? sv[p] : 1ull);
                                }
                            }
                            if (!tt::try_vec_grow(per_sw_sigs[i], per_sw_sigs[i].size() + 1u))
                                return VK_ERROR_OUT_OF_HOST_MEMORY;
                            per_sw_sigs[i].push_back({ std::move(sw), is_tl ? v : 1ull });
                        } else if (sub_has_sw) {
                            kss.push_back(ss[j]);
                            if (!sv.empty()) ksv.push_back(v);
                        }
                    }
                    if (sub_has_sw) {
                        any_sw = true;
                        if (kept_sig_sems.empty() && !tt::try_vec_grow(kept_sig_sems, submitCount))
                            return VK_ERROR_OUT_OF_HOST_MEMORY;
                        kept_sig_sems.push_back(std::move(kss));
                        subs[i].signalSemaphoreCount = (uint32_t)kept_sig_sems.back().size();
                        subs[i].pSignalSemaphores = kept_sig_sems.back().empty() ? NULL : kept_sig_sems.back().data();
                        if (tl) {
                            if (kept_sig_vals.empty() && !tt::try_vec_grow(kept_sig_vals, submitCount))
                                return VK_ERROR_OUT_OF_HOST_MEMORY;
                            kept_sig_vals.push_back(std::move(ksv));
                            tl->signalSemaphoreValueCount = (uint32_t)kept_sig_vals.back().size();
                            tl->pSignalSemaphoreValues = kept_sig_vals.back().empty() ? NULL : kept_sig_vals.back().data();
                        }
                    }
                }
            }
        }
    }

    if (!any_km && !any_sw) {
        vk_nosuspend ns;
        return real_fn(q, submitCount, subs, fence);
    }

    if (VkResult lost = km_queue_lost(q)) return lost;
    VkDevice fence_dev = ambiguous ? VK_NULL_HANDLE : dev;
    PFN_vkCreateFence cf = __atomic_load_n(&tt_real_vkCreateFence, __ATOMIC_ACQUIRE);
    PFN_vkDestroyFence df = __atomic_load_n(&tt_real_vkDestroyFence, __ATOMIC_ACQUIRE);
    const std::vector<submit_km_acq> kNoAcq;
    for (uint32_t i = 0; i < submitCount; i++) {
        const auto &acqs_i = per_acqs.empty() ? kNoAcq : per_acqs[i];
        std::vector<submit_km_rel> empty_rels;
        std::vector<submit_sw_sig> empty_sigs;
        auto &rels_i = per_rels.empty() ? empty_rels : per_rels[i];
        auto &sigs_i = per_sw_sigs.empty() ? empty_sigs : per_sw_sigs[i];
        if (!acqs_i.empty()) {
            VkResult ar = submit_acquire_kms(acqs_i);
            if (ar != VK_SUCCESS) return ar;
        }
        if (!per_sw_waits.empty() && !per_sw_waits[i].empty()) {
            VkResult wr = submit_wait_sw_syncs(per_sw_waits[i]);
            if (wr != VK_SUCCESS) { submit_rollback_kms(acqs_i); return wr; }
        }
        bool is_last = (i == submitCount - 1);
        VkFence sub_fence = is_last ? fence : VK_NULL_HANDLE;
        VkFence tmp_fence = VK_NULL_HANDLE;
        bool need_rel = !rels_i.empty() || !sigs_i.empty();
        bool immediate_rel = need_rel && sigs_i.empty() && subs[i].pNext == NULL &&
                             subs[i].waitSemaphoreCount == 0 &&
                             subs[i].commandBufferCount == 0 &&
                             subs[i].signalSemaphoreCount == 0 &&
                             km_rels_all_acquired(acqs_i, rels_i);
        if (need_rel && !immediate_rel && sub_fence == VK_NULL_HANDLE && fence_dev != VK_NULL_HANDLE && cf) {
            VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
            vk_nosuspend ns;
            if (cf(fence_dev, &fci, NULL, &tmp_fence) != VK_SUCCESS) tmp_fence = VK_NULL_HANDLE;
        }
        VkResult sr;
        { vk_nosuspend ns; sr = real_fn(q, 1, &subs[i], tmp_fence != VK_NULL_HANDLE ? tmp_fence : sub_fence); }
        if (sr != VK_SUCCESS) {
            if (tmp_fence != VK_NULL_HANDLE && fence_dev != VK_NULL_HANDLE && df) { vk_nosuspend ns; df(fence_dev, tmp_fence, NULL); }
            submit_rollback_kms(acqs_i);
            return sr;
        }
        if (immediate_rel) {
            submit_release_kms(rels_i);
        } else if (need_rel) {
            sr = km_release_when_done(q, fence_dev, tmp_fence, real_fn, NULL, rels_i, sigs_i);
            if (sr != VK_SUCCESS) return sr;
        }
    }
    return VK_SUCCESS;
}

static __attribute__((noinline)) VkResult vk_queue_submit2_win32_slow(
    PFN_vkQueueSubmit2 real_fn, VkQueue q, uint32_t submitCount, const VkSubmitInfo2 *pSubmits, VkFence fence)
{
    size_t sbytes = 0;
    if (submitCount && (!pSubmits || !tt::checked_mul((size_t)submitCount, sizeof(VkSubmitInfo2), &sbytes) ||
                        !vk_can_read(pSubmits, sbytes)))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    void *qkey = NULL;
    if (q && !vk_read_val((void *const *)q, &qkey)) return VK_ERROR_DEVICE_LOST;
    constexpr uint32_t kSubStack = 4;
    VkSubmitInfo2 subs_sbo[kSubStack];
    std::vector<VkSubmitInfo2> subs_dyn;
    VkSubmitInfo2 *subs = subs_sbo;
    if (submitCount > kSubStack) {
        if (!tt::try_alloc_probe(sbytes)) return VK_ERROR_OUT_OF_HOST_MEMORY;
        subs_dyn.resize(submitCount);
        subs = subs_dyn.data();
    }
    if (sbytes && !tt_peek_copy(subs, pSubmits, sbytes)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    std::optional<std::deque<std::vector<char>>> bufs;
    std::vector<std::vector<raw_km_acq>> raw_acqs;
    std::vector<std::vector<raw_km_rel>> raw_rels;
    std::vector<std::vector<submit_km_acq>> per_acqs;
    std::vector<std::vector<submit_km_rel>> per_rels;
    std::vector<std::vector<submit_sw_wait>> per_sw_waits;
    std::vector<std::vector<submit_sw_sig>> per_sw_sigs;
    std::vector<std::vector<VkSemaphoreSubmitInfo>> kept_wait_infos, kept_sig_infos;
    bool any_km = false, any_sw = false, any_sems = false;
    bool has_sw_global = sw_sem_bloom.any();
    VkDevice dev = VK_NULL_HANDLE;
    bool ambiguous = false;

    for (uint32_t i = 0; i < submitCount; i++) {
        if (subs[i].waitSemaphoreInfoCount != 0 || subs[i].signalSemaphoreInfoCount != 0)
            any_sems = true;
        if (subs[i].pNext && !vk_pnext_readable(subs[i].pNext)) return VK_ERROR_INVALID_EXTERNAL_HANDLE;
        int last_mod = -1, idx = 0;
        const void *orig_next = subs[i].pNext;
        for (const VkBaseInStructure *s = (const VkBaseInStructure *)orig_next; s; idx++) {
            VkBaseInStructure hdr;
            if (!vk_read_val(s, &hdr)) return VK_ERROR_INVALID_EXTERNAL_HANDLE;
            if (hdr.sType == VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR ||
                hdr.sType == VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_NV)
                last_mod = idx;
            s = hdr.pNext;
        }
        if (last_mod < 0) continue;
        subs[i].pNext = NULL;
        const void **tail = &subs[i].pNext;
        const void *after_last = NULL;
        int k = 0;
        for (const VkBaseInStructure *s = (const VkBaseInStructure *)orig_next; s && k <= last_mod; k++) {
            VkBaseInStructure hdr;
            if (!vk_read_val(s, &hdr)) return VK_ERROR_INVALID_EXTERNAL_HANDLE;
            if (k == last_mod) after_last = hdr.pNext;
            if (hdr.sType == VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR ||
                hdr.sType == VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_NV) {
                if (raw_acqs.empty()) {
                    size_t kb = 0;
                    if (!tt::checked_mul((size_t)submitCount, sizeof(std::vector<raw_km_acq>) + sizeof(std::vector<raw_km_rel>), &kb) ||
                        !tt::try_alloc_probe(kb))
                        return VK_ERROR_OUT_OF_HOST_MEMORY;
                    raw_acqs.resize(submitCount);
                    raw_rels.resize(submitCount);
                }
                VkResult cr = submit_snapshot_km((const VkWin32KeyedMutexAcquireReleaseInfoKHR_ *)s, raw_acqs[i], raw_rels[i]);
                if (cr != VK_SUCCESS) return cr;
                if (!raw_acqs[i].empty() || !raw_rels[i].empty()) any_km = true;
            } else {
                if (!vk_try_opt_deque_init(bufs)) return VK_ERROR_OUT_OF_HOST_MEMORY;
                if (!ext_append_cloned_pnext(s, *bufs, &tail)) return VK_ERROR_INVALID_EXTERNAL_HANDLE;
            }
            s = hdr.pNext;
        }
        *tail = after_last;
    }

    struct raw_sub2_sems {
        std::vector<VkSemaphoreSubmitInfo> wi, si;
    };
    std::vector<raw_sub2_sems> raw_sems2;
    bool any_sw_cand = false;
    if (has_sw_global && any_sems) {
        size_t rs_bytes = 0;
        if (!tt::checked_mul((size_t)submitCount, sizeof(raw_sub2_sems), &rs_bytes) || !tt::try_alloc_probe(rs_bytes))
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        raw_sems2.resize(submitCount);
        for (uint32_t i = 0; i < submitCount; i++) {
            if (subs[i].waitSemaphoreInfoCount) {
                uint32_t wn = subs[i].waitSemaphoreInfoCount;
                size_t wb = 0;
                if (!vk_can_read_array(subs[i].pWaitSemaphoreInfos, wn) ||
                    !tt::checked_mul((size_t)wn, sizeof(VkSemaphoreSubmitInfo), &wb) || !tt::try_alloc_probe(wb))
                    return VK_ERROR_OUT_OF_HOST_MEMORY;
                raw_sems2[i].wi.resize(wn);
                if (!tt_peek_copy(raw_sems2[i].wi.data(), subs[i].pWaitSemaphoreInfos, wb))
                    return VK_ERROR_OUT_OF_HOST_MEMORY;
                for (const auto &info : raw_sems2[i].wi)
                    if (sw_sem_bloom.may_match_unchecked((uint64_t)info.semaphore)) { any_sw_cand = true; break; }
            }
            if (subs[i].signalSemaphoreInfoCount) {
                uint32_t sn = subs[i].signalSemaphoreInfoCount;
                size_t sb = 0;
                if (!vk_can_read_array(subs[i].pSignalSemaphoreInfos, sn) ||
                    !tt::checked_mul((size_t)sn, sizeof(VkSemaphoreSubmitInfo), &sb) || !tt::try_alloc_probe(sb))
                    return VK_ERROR_OUT_OF_HOST_MEMORY;
                raw_sems2[i].si.resize(sn);
                if (!tt_peek_copy(raw_sems2[i].si.data(), subs[i].pSignalSemaphoreInfos, sb))
                    return VK_ERROR_OUT_OF_HOST_MEMORY;
                if (!any_sw_cand) {
                    for (const auto &info : raw_sems2[i].si)
                        if (sw_sem_bloom.may_match_unchecked((uint64_t)info.semaphore)) { any_sw_cand = true; break; }
                }
            }
        }
    }

    if (any_km) {
        size_t pb = 0;
        if (!tt::checked_mul((size_t)submitCount, sizeof(std::vector<submit_km_acq>) + sizeof(std::vector<submit_km_rel>), &pb) ||
            !tt::try_alloc_probe(pb))
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        per_acqs.resize(submitCount);
        per_rels.resize(submitCount);
    }

    if (any_km || any_sw_cand) {
        tt::SysvScopedLock l(vk_lock);
        dev = vk_dev_for_queue_locked(q, qkey, &ambiguous);
        if (any_km) {
            for (uint32_t i = 0; i < submitCount; i++) {
                if (raw_acqs[i].empty() && raw_rels[i].empty()) continue;
                VkResult cr = submit_resolve_km_locked(raw_acqs[i], raw_rels[i], per_acqs[i], per_rels[i], dev, qkey, ambiguous);
                if (cr != VK_SUCCESS) return cr;
            }
        }
        if (any_sw_cand) {
            for (uint32_t i = 0; i < submitCount; i++) {
                if (!raw_sems2[i].wi.empty()) {
                    const auto &wi = raw_sems2[i].wi;
                    bool sub_has_sw = false;
                    std::vector<VkSemaphoreSubmitInfo> kwi;
                    for (size_t j = 0; j < wi.size(); j++) {
                        bool is_tl = false;
                        auto sw = ext_lookup_sw_sem_q_locked(dev, qkey, ambiguous, wi[j].semaphore, &is_tl);
                        if (sw) {
                            if (!sub_has_sw) {
                                sub_has_sw = true;
                                if (per_sw_waits.empty()) {
                                    if (!tt::try_vec_grow(per_sw_waits, submitCount))
                                        return VK_ERROR_OUT_OF_HOST_MEMORY;
                                    per_sw_waits.resize(submitCount);
                                }
                                if (!tt::try_vec_grow(kwi, wi.size()))
                                    return VK_ERROR_OUT_OF_HOST_MEMORY;
                                for (size_t p = 0; p < j; p++) kwi.push_back(wi[p]);
                            }
                            if (!tt::try_vec_grow(per_sw_waits[i], per_sw_waits[i].size() + 1u))
                                return VK_ERROR_OUT_OF_HOST_MEMORY;
                            per_sw_waits[i].push_back({ std::move(sw), is_tl ? wi[j].value : 1ull, is_tl });
                        } else if (sub_has_sw) {
                            kwi.push_back(wi[j]);
                        }
                    }
                    if (sub_has_sw) {
                        any_sw = true;
                        if (kept_wait_infos.empty() && !tt::try_vec_grow(kept_wait_infos, submitCount))
                            return VK_ERROR_OUT_OF_HOST_MEMORY;
                        kept_wait_infos.push_back(std::move(kwi));
                        subs[i].waitSemaphoreInfoCount = (uint32_t)kept_wait_infos.back().size();
                        subs[i].pWaitSemaphoreInfos = kept_wait_infos.back().empty() ? NULL : kept_wait_infos.back().data();
                    }
                }
                if (!raw_sems2[i].si.empty()) {
                    const auto &si = raw_sems2[i].si;
                    bool sub_has_sw = false;
                    std::vector<VkSemaphoreSubmitInfo> ksi;
                    for (size_t j = 0; j < si.size(); j++) {
                        bool is_tl = false;
                        auto sw = ext_lookup_sw_sem_q_locked(dev, qkey, ambiguous, si[j].semaphore, &is_tl);
                        if (sw) {
                            if (!sub_has_sw) {
                                sub_has_sw = true;
                                if (per_sw_sigs.empty()) {
                                    if (!tt::try_vec_grow(per_sw_sigs, submitCount))
                                        return VK_ERROR_OUT_OF_HOST_MEMORY;
                                    per_sw_sigs.resize(submitCount);
                                }
                                if (!tt::try_vec_grow(ksi, si.size()))
                                    return VK_ERROR_OUT_OF_HOST_MEMORY;
                                for (size_t p = 0; p < j; p++) ksi.push_back(si[p]);
                            }
                            if (!tt::try_vec_grow(per_sw_sigs[i], per_sw_sigs[i].size() + 1u))
                                return VK_ERROR_OUT_OF_HOST_MEMORY;
                            per_sw_sigs[i].push_back({ std::move(sw), is_tl ? si[j].value : 1ull });
                        } else if (sub_has_sw) {
                            ksi.push_back(si[j]);
                        }
                    }
                    if (sub_has_sw) {
                        any_sw = true;
                        if (kept_sig_infos.empty() && !tt::try_vec_grow(kept_sig_infos, submitCount))
                            return VK_ERROR_OUT_OF_HOST_MEMORY;
                        kept_sig_infos.push_back(std::move(ksi));
                        subs[i].signalSemaphoreInfoCount = (uint32_t)kept_sig_infos.back().size();
                        subs[i].pSignalSemaphoreInfos = kept_sig_infos.back().empty() ? NULL : kept_sig_infos.back().data();
                    }
                }
            }
        }
    }

    if (!any_km && !any_sw) {
        vk_nosuspend ns;
        return real_fn(q, submitCount, subs, fence);
    }

    if (VkResult lost = km_queue_lost(q)) return lost;
    VkDevice fence_dev = ambiguous ? VK_NULL_HANDLE : dev;
    PFN_vkCreateFence cf = __atomic_load_n(&tt_real_vkCreateFence, __ATOMIC_ACQUIRE);
    PFN_vkDestroyFence df = __atomic_load_n(&tt_real_vkDestroyFence, __ATOMIC_ACQUIRE);
    const std::vector<submit_km_acq> kNoAcq;
    for (uint32_t i = 0; i < submitCount; i++) {
        const auto &acqs_i = per_acqs.empty() ? kNoAcq : per_acqs[i];
        std::vector<submit_km_rel> empty_rels;
        std::vector<submit_sw_sig> empty_sigs;
        auto &rels_i = per_rels.empty() ? empty_rels : per_rels[i];
        auto &sigs_i = per_sw_sigs.empty() ? empty_sigs : per_sw_sigs[i];
        if (!acqs_i.empty()) {
            VkResult ar = submit_acquire_kms(acqs_i);
            if (ar != VK_SUCCESS) return ar;
        }
        if (!per_sw_waits.empty() && !per_sw_waits[i].empty()) {
            VkResult wr = submit_wait_sw_syncs(per_sw_waits[i]);
            if (wr != VK_SUCCESS) { submit_rollback_kms(acqs_i); return wr; }
        }
        bool is_last = (i == submitCount - 1);
        VkFence sub_fence = is_last ? fence : VK_NULL_HANDLE;
        VkFence tmp_fence = VK_NULL_HANDLE;
        bool need_rel = !rels_i.empty() || !sigs_i.empty();
        bool immediate_rel = need_rel && sigs_i.empty() && subs[i].pNext == NULL &&
                             subs[i].waitSemaphoreInfoCount == 0 &&
                             subs[i].commandBufferInfoCount == 0 &&
                             subs[i].signalSemaphoreInfoCount == 0 &&
                             km_rels_all_acquired(acqs_i, rels_i);
        if (need_rel && !immediate_rel && sub_fence == VK_NULL_HANDLE && fence_dev != VK_NULL_HANDLE && cf) {
            VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
            vk_nosuspend ns;
            if (cf(fence_dev, &fci, NULL, &tmp_fence) != VK_SUCCESS) tmp_fence = VK_NULL_HANDLE;
        }
        VkResult sr;
        { vk_nosuspend ns; sr = real_fn(q, 1, &subs[i], tmp_fence != VK_NULL_HANDLE ? tmp_fence : sub_fence); }
        if (sr != VK_SUCCESS) {
            if (tmp_fence != VK_NULL_HANDLE && fence_dev != VK_NULL_HANDLE && df) { vk_nosuspend ns; df(fence_dev, tmp_fence, NULL); }
            submit_rollback_kms(acqs_i);
            return sr;
        }
        if (immediate_rel) {
            submit_release_kms(rels_i);
        } else if (need_rel) {
            sr = km_release_when_done(q, fence_dev, tmp_fence, NULL, real_fn, rels_i, sigs_i);
            if (sr != VK_SUCCESS) return sr;
        }
    }
    return VK_SUCCESS;
}

static VKT_WINAPI VkResult tt_vk_special_vkQueueSubmit(VkQueue q, uint32_t submitCount, const VkSubmitInfo *pSubmits, VkFence fence)
{
    PFN_vkQueueSubmit real_fn = __atomic_load_n(&tt_real_vkQueueSubmit, __ATOMIC_ACQUIRE);
    if (!real_fn) return VK_ERROR_INITIALIZATION_FAILED;
    bool has_sw = sw_sem_bloom.any();
    bool need_xlate = false;
    if (!vk_validate_submits(submitCount, pSubmits, &need_xlate, has_sw))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (__builtin_expect(need_xlate, 0))
        return vk_queue_submit_win32_slow(real_fn, q, submitCount, pSubmits, fence);
    vk_nosuspend ns;
    return real_fn(q, submitCount, pSubmits, fence);
}

static VKT_WINAPI VkResult tt_vk_special_vkQueueSubmit2(VkQueue q, uint32_t submitCount, const VkSubmitInfo2 *pSubmits, VkFence fence)
{
    PFN_vkQueueSubmit2 real_fn = __atomic_load_n(&tt_real_vkQueueSubmit2, __ATOMIC_ACQUIRE);
    if (!real_fn) return VK_ERROR_INITIALIZATION_FAILED;
    bool has_sw = sw_sem_bloom.any();
    bool need_xlate = false;
    if (!vk_validate_submits2(submitCount, pSubmits, &need_xlate, has_sw))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (__builtin_expect(need_xlate, 0))
        return vk_queue_submit2_win32_slow(real_fn, q, submitCount, pSubmits, fence);
    vk_nosuspend ns;
    return real_fn(q, submitCount, pSubmits, fence);
}

static VKT_WINAPI VkResult tt_vk_special_vkQueueSubmit2KHR(VkQueue q, uint32_t submitCount, const VkSubmitInfo2 *pSubmits, VkFence fence)
{
    PFN_vkQueueSubmit2KHR real_fn = __atomic_load_n(&tt_real_vkQueueSubmit2KHR, __ATOMIC_ACQUIRE);
    if (!real_fn) return VK_ERROR_INITIALIZATION_FAILED;
    bool has_sw = sw_sem_bloom.any();
    bool need_xlate = false;
    if (!vk_validate_submits2(submitCount, pSubmits, &need_xlate, has_sw))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (__builtin_expect(need_xlate, 0))
        return vk_queue_submit2_win32_slow(real_fn, q, submitCount, pSubmits, fence);
    vk_nosuspend ns;
    return real_fn(q, submitCount, pSubmits, fence);
}

static void remote_device_extensions(VkPhysicalDevice pd, const VkDeviceCreateInfo *ci, std::vector<const char *> *exts);
static void remote_device_created(VkDevice dev, VkPhysicalDevice pd, const VkDeviceCreateInfo *ci, const std::vector<const char *> &exts);
static PFN_vkReleaseSwapchainImagesKHR image_release_of(VkDevice dev, VkPhysicalDevice pd);
static VKT_WINAPI void tt_vk_special_vkDestroyDevice(VkDevice dev, const VkAllocationCallbacks *a);
static VKT_WINAPI VkResult tt_vk_special_vkCreateDevice(VkPhysicalDevice pd, const VkDeviceCreateInfo *ci, const VkAllocationCallbacks *a, VkDevice *out)
{
    (void)a;
    VkDeviceCreateInfo ci_snap;
    if (!ci || !out || !tt_peek_copy(&ci_snap, ci, sizeof ci_snap)) return VK_ERROR_INITIALIZATION_FAILED;
    if (!vk_can_write(out, sizeof *out)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    ci = &ci_snap;
    if (!vk_can_read_array(ci->ppEnabledExtensionNames, ci->enabledExtensionCount) ||
        !vk_can_read_array(ci->pQueueCreateInfos, ci->queueCreateInfoCount))
        return VK_ERROR_INITIALIZATION_FAILED;
    if (ci->pEnabledFeatures && !vk_can_read(ci->pEnabledFeatures, sizeof *ci->pEnabledFeatures))
        return VK_ERROR_INITIALIZATION_FAILED;
    if (ci->pNext && !vk_pnext_readable(ci->pNext))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    for (uint32_t i = 0; i < ci->queueCreateInfoCount; i++) {
        VkDeviceQueueCreateInfo qci;
        if (!vk_read_val(&ci->pQueueCreateInfos[i], &qci) ||
            !vk_can_read_array(qci.pQueuePriorities, qci.queueCount) ||
            (qci.pNext && !vk_pnext_readable(qci.pNext)))
            return VK_ERROR_INITIALIZATION_FAILED;
    }
    bool want_mem = false, want_nv_mem = false, want_km = false, want_sem = false, want_fence = false;
    std::vector<const char *> base_exts;
    VkResult tr = ext_win32_translate_device_exts(ci, &base_exts, &want_mem, &want_nv_mem, &want_km, &want_sem, &want_fence);
    if (tr != VK_SUCCESS) return tr;
    /* every device can present into another process's window (Chromium's GPU process does) */
    std::vector<const char *> exts;
    size_t need_exts = 0;
    if (!tt::checked_add(base_exts.size(), (size_t)8, &need_exts) || !tt::try_vec_grow(exts, need_exts))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    exts.assign(base_exts.begin(), base_exts.end());
    remote_device_extensions(pd, ci, &exts);
    VkDeviceCreateInfo c = *ci;
    c.enabledLayerCount = 0; c.ppEnabledLayerNames = NULL;
    c.enabledExtensionCount = (uint32_t)exts.size(); c.ppEnabledExtensionNames = exts.data();
    PFN_vkCreateDevice real_cd = __atomic_load_n(&tt_real_vkCreateDevice, __ATOMIC_ACQUIRE);
    VkDevice dev = VK_NULL_HANDLE;
    VkResult r;
    { vk_nosuspend ns; r = real_cd(pd, &c, NULL, &dev); }
    if (r != VK_SUCCESS && exts.size() != base_exts.size()) {
        c.enabledExtensionCount = (uint32_t)base_exts.size(); c.ppEnabledExtensionNames = base_exts.data();
        { vk_nosuspend ns; r = real_cd(pd, &c, NULL, &dev); }
        exts.assign(base_exts.begin(), base_exts.end());
    }
    if (r == VK_SUCCESS) {
        remote_device_created(dev, pd, ci, exts);
        ext_win32_device_created(dev, pd, want_mem, want_nv_mem, want_km, want_sem, want_fence);
        if (!cpu_icd_device_created(dev, pd) || !dev_dispatch_register(dev) ||
            !tt_poke_copy(out, &dev, sizeof dev)) {
            tt_vk_special_vkDestroyDevice(dev, NULL);
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        if (__builtin_expect(tt_wl_glass_seen(), 0)) tt_dcomp_hook_glass_d3d();
    }
    if (__builtin_expect(tt_debug, 0)) vk_log_exts("vkCreateDevice", r, NULL, ci->ppEnabledExtensionNames, ci->enabledExtensionCount);
    return r;
}

/* takes the thunk's place with TITANIA_DEBUG (guest_fn) */
static __attribute__((cold)) VKT_WINAPI VkResult traced_vkWaitSemaphores(VkDevice d, const VkSemaphoreWaitInfo *wi, uint64_t timeout)
{
    VkResult r = tt_vk_vkWaitSemaphores(d, wi, timeout);
    if (tt_debug > 2 || r != VK_SUCCESS) {
        static unsigned n;
        extern bool tt_trace_budget_of(unsigned *n, const char *what, unsigned first);
        if (tt_trace_budget_of(&n, "vulkan vkWaitSemaphores", 16))
            tt_log("vkWaitSemaphores(count=%u, value0=%llu, timeout=%llu) -> %d\n", wi->semaphoreCount,
                   (unsigned long long)(wi->semaphoreCount ? wi->pValues[0] : 0), (unsigned long long)timeout, r);
    }
    return r;
}


/* ------------------------------------------------------------------ calibrated timestamps: the QPC time domain */

/* Windows drivers calibrate against VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR (DXVK and VKD3D-Proton
 * map present timing and GetClockCalibration to QPC with it); Linux drivers offer CLOCK_MONOTONIC(_RAW).
 * Titania's QPC is CLOCK_BOOTTIME in 100 ns ticks (tt_qpc_100ns): CLOCK_MONOTONIC plus the time the host
 * spent suspended. QPC is offered wherever the driver calibrates CLOCK_MONOTONIC, and its timestamps are the
 * driver's plus that time (tt_suspend_bias_ns, constant between suspends, so two calibrations differ by what
 * the driver's did), divided by 100. Present timing (VK_EXT_present_timing) reaches QPC the same way: its
 * swapchain and present-stage domains are calibrated against QPC in this call. The Linux clock domains are
 * not listed, as on Windows. */
template <bool Host>
static VkResult calibrateable_domains_impl(VkResult (*real)(VkPhysicalDevice, uint32_t *, VkTimeDomainKHR *), VkPhysicalDevice pd, uint32_t *count, VkTimeDomainKHR *out)
{
    uint32_t cap = 0;
    if constexpr (Host) {
        if (!count) return VK_ERROR_OUT_OF_HOST_MEMORY;
        if (out) cap = *count;
    } else {
        if (!count || !vk_can_write(count, sizeof *count) || (out && !tt_peek_copy(&cap, count, sizeof cap)))
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        if (out && cap && !vk_can_write_array(out, cap)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    if (!real) return VK_ERROR_EXTENSION_NOT_PRESENT;
    uint32_t n = 0;
    VkResult r;
    { vk_nosuspend ns; r = real(pd, &n, NULL); }
    if (r < 0) return r;
    std::unique_ptr<VkTimeDomainKHR[]> host;
    if (n) {
        size_t hbytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(VkTimeDomainKHR), &hbytes)) return VK_ERROR_OUT_OF_HOST_MEMORY;
        host.reset(new (std::nothrow) VkTimeDomainKHR[n]);
        if (!host) return VK_ERROR_OUT_OF_HOST_MEMORY;
        uint32_t hcap = n;
        { vk_nosuspend ns; r = real(pd, &n, host.get()); }
        if (r < 0) return r;
        if (n > hcap) n = hcap;
    }
    std::vector<VkTimeDomainKHR> mine;
    if (!tt::try_vec_grow(mine, n)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    for (uint32_t i = 0; i < n; i++) {
        VkTimeDomainKHR d = host[i];
        if (d == VK_TIME_DOMAIN_CLOCK_MONOTONIC_RAW_KHR) continue;
        if (d == VK_TIME_DOMAIN_CLOCK_MONOTONIC_KHR) d = VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR;
        if (std::find(mine.begin(), mine.end(), d) == mine.end()) mine.push_back(d);
    }
    if (!out) {
        uint32_t sz = (uint32_t)mine.size();
        if constexpr (Host) {
            *count = sz;
            return VK_SUCCESS;
        } else {
            return tt_poke_copy(count, &sz, sizeof sz) ? VK_SUCCESS : VK_ERROR_OUT_OF_HOST_MEMORY;
        }
    }
    uint32_t k = std::min(cap, (uint32_t)mine.size());
    if constexpr (Host) {
        if (k) memcpy(out, mine.data(), (size_t)k * sizeof(VkTimeDomainKHR));
        *count = k;
    } else {
        size_t obytes = 0;
        if (k && (!tt::checked_mul((size_t)k, sizeof(VkTimeDomainKHR), &obytes) ||
                  !vk_can_write(out, obytes) || !tt_poke_copy(out, mine.data(), obytes)))
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        if (!tt_poke_copy(count, &k, sizeof k)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    return k < mine.size() ? VK_INCOMPLETE : VK_SUCCESS;
}
static VkResult calibrateable_domains(VkResult (*real)(VkPhysicalDevice, uint32_t *, VkTimeDomainKHR *), VkPhysicalDevice pd, uint32_t *count, VkTimeDomainKHR *out)
{ return calibrateable_domains_impl<false>(real, pd, count, out); }
static VKT_WINAPI VkResult tt_vk_special_vkGetPhysicalDeviceCalibrateableTimeDomainsKHR(VkPhysicalDevice pd, uint32_t *count, VkTimeDomainKHR *out)
{ return calibrateable_domains(__atomic_load_n(&tt_real_vkGetPhysicalDeviceCalibrateableTimeDomainsKHR, __ATOMIC_ACQUIRE), pd, count, out); }
static VKT_WINAPI VkResult tt_vk_special_vkGetPhysicalDeviceCalibrateableTimeDomainsEXT(VkPhysicalDevice pd, uint32_t *count, VkTimeDomainKHR *out)
{ return calibrateable_domains(__atomic_load_n(&tt_real_vkGetPhysicalDeviceCalibrateableTimeDomainsEXT, __ATOMIC_ACQUIRE), pd, count, out); }

template <bool Host>
static VkResult calibrated_timestamps_impl(VkResult (*real)(VkDevice, uint32_t, const VkCalibratedTimestampInfoKHR *, uint64_t *, uint64_t *),
                                           VkDevice dev, uint32_t n, const VkCalibratedTimestampInfoKHR *info, uint64_t *ts, uint64_t *dev_max)
{
    size_t ibytes = 0, tbytes = 0;
    if constexpr (Host) {
        if (n && (!info || !ts || !tt::checked_mul((size_t)n, sizeof(VkCalibratedTimestampInfoKHR), &ibytes)))
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        (void)tbytes;
    } else {
        if (n && (!info || !tt::checked_mul((size_t)n, sizeof(VkCalibratedTimestampInfoKHR), &ibytes) || !vk_can_read(info, ibytes)))
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        if (n && (!ts || !tt::checked_mul((size_t)n, sizeof(uint64_t), &tbytes) || !vk_can_write(ts, tbytes)))
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        if (dev_max && !vk_can_write(dev_max, sizeof(uint64_t)))
            return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    if (!real) return VK_ERROR_EXTENSION_NOT_PRESENT;
    if (!n) {
        if constexpr (Host) {
            vk_nosuspend ns;
            return real(dev, 0, NULL, NULL, dev_max);
        } else {
            uint64_t local_dev_max = 0;
            VkResult r;
            { vk_nosuspend ns; r = real(dev, 0, NULL, NULL, dev_max ? &local_dev_max : NULL); }
            if (r == VK_SUCCESS && dev_max && !tt_poke_copy(dev_max, &local_dev_max, sizeof local_dev_max))
                return VK_ERROR_OUT_OF_HOST_MEMORY;
            return r;
        }
    }
    VkCalibratedTimestampInfoKHR stack_host[16];
    uint64_t stack_ts[Host ? 1 : 16];
    uint8_t stack_qpc[16];
    void *heap_buf = NULL;
    VkCalibratedTimestampInfoKHR *host = stack_host;
    uint64_t *host_ts = Host ? ts : stack_ts;
    uint8_t *qpc_flags = stack_qpc;
    if (n > 16u) {
        size_t host_bytes = 0, total_bytes = 0;
        if (__builtin_add_overflow(ibytes, (size_t)7u, &host_bytes)) return VK_ERROR_OUT_OF_HOST_MEMORY;
        host_bytes &= ~(size_t)7u;
        if constexpr (Host) {
            if (__builtin_add_overflow(host_bytes, (size_t)n, &total_bytes))
                return VK_ERROR_OUT_OF_HOST_MEMORY;
            heap_buf = malloc(total_bytes);
            if (!heap_buf) return VK_ERROR_OUT_OF_HOST_MEMORY;
            host = (VkCalibratedTimestampInfoKHR *)heap_buf;
            qpc_flags = (uint8_t *)heap_buf + host_bytes;
        } else {
            if (__builtin_add_overflow(host_bytes, tbytes, &total_bytes) ||
                __builtin_add_overflow(total_bytes, (size_t)n, &total_bytes))
                return VK_ERROR_OUT_OF_HOST_MEMORY;
            heap_buf = malloc(total_bytes);
            if (!heap_buf) return VK_ERROR_OUT_OF_HOST_MEMORY;
            host = (VkCalibratedTimestampInfoKHR *)heap_buf;
            host_ts = (uint64_t *)((uint8_t *)heap_buf + host_bytes);
            qpc_flags = (uint8_t *)heap_buf + host_bytes + tbytes;
        }
    }
    struct FreeBuf { void *p; ~FreeBuf() { free(p); } } guard{ heap_buf };
    if constexpr (Host) {
        memcpy(host, info, ibytes);
    } else {
        if (!tt_peek_copy(host, info, ibytes))
            return VK_ERROR_OUT_OF_HOST_MEMORY;   /* pNext chains (swapchain domains) stay as they are */
    }
    bool any_qpc = false;
    for (uint32_t i = 0; i < n; i++) {
        if (host[i].timeDomain == VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR) {
            host[i].timeDomain = VK_TIME_DOMAIN_CLOCK_MONOTONIC_KHR;
            qpc_flags[i] = 1;
            any_qpc = true;
        } else {
            qpc_flags[i] = 0;
        }
    }
    uint64_t local_dev_max = 0;
    VkResult r;
    {
        vk_nosuspend ns;
        r = real(dev, n, host, host_ts, Host ? dev_max : (dev_max ? &local_dev_max : NULL));
    }
    if (r == VK_SUCCESS) {
        if (any_qpc) {   /* maxDeviation stays in nanoseconds, as the spec defines it */
            /* bug: the driver's CLOCK_MONOTONIC went out as QPC unshifted: after a host suspend every calibration
             * (DXVK's and VKD3D-Proton's present timing, GetClockCalibration) lay the suspended time behind QPC */
            /* the bias is checked against the clocks here, with the first such timestamp as the CLOCK_MONOTONIC
             * reading of just now: a calibration is never converted with the bias of before a resume (DXVK
             * recalibrates in the first frame after one and keeps the pair for a second) */
            uint64_t bias = 0; bool have = false;
            for (uint32_t i = 0; i < n; i++) if (qpc_flags[i]) {
                if (!have) { bias = (uint64_t)tt_suspend_bias_ns_at((int64_t)host_ts[i]); have = true; }
                host_ts[i] = (host_ts[i] + bias) / 100;
            }
        }
        if constexpr (!Host) {
            if (!tt_poke_copy(ts, host_ts, tbytes))
                return VK_ERROR_OUT_OF_HOST_MEMORY;
            if (dev_max && !tt_poke_copy(dev_max, &local_dev_max, sizeof local_dev_max))
                return VK_ERROR_OUT_OF_HOST_MEMORY;
        } else {
            (void)local_dev_max;
        }
    }
    return r;
}
static VkResult calibrated_timestamps(VkResult (*real)(VkDevice, uint32_t, const VkCalibratedTimestampInfoKHR *, uint64_t *, uint64_t *),
                                      VkDevice dev, uint32_t n, const VkCalibratedTimestampInfoKHR *info, uint64_t *ts, uint64_t *dev_max)
{ return calibrated_timestamps_impl<false>(real, dev, n, info, ts, dev_max); }
static VKT_WINAPI VkResult tt_vk_special_vkGetCalibratedTimestampsKHR(VkDevice dev, uint32_t n, const VkCalibratedTimestampInfoKHR *info, uint64_t *ts, uint64_t *dev_max)
{ return calibrated_timestamps(__atomic_load_n(&tt_real_vkGetCalibratedTimestampsKHR, __ATOMIC_ACQUIRE), dev, n, info, ts, dev_max); }
static VKT_WINAPI VkResult tt_vk_special_vkGetCalibratedTimestampsEXT(VkDevice dev, uint32_t n, const VkCalibratedTimestampInfoKHR *info, uint64_t *ts, uint64_t *dev_max)
{ return calibrated_timestamps(__atomic_load_n(&tt_real_vkGetCalibratedTimestampsEXT, __ATOMIC_ACQUIRE), dev, n, info, ts, dev_max); }

/* ------------------------------------------------------------------ swapchains on another process's window */
/* Swapchains on this process's windows (bugs 266, 282). Every Wayland VkSurfaceKHR has a wl_surface of
 * its own: the window's content subsurface, or a sibling of it while another VkSurfaceKHR holds that
 * (wayland_popup.cpp), because Mesa's Wayland WSI (25.x on) gives each swapchain a wp_fifo_v1,
 * wp_commit_timer_v1 and (IMMEDIATE) wp_tearing_control_v1 on its surface, counts swapchains per
 * VkSurfaceKHR only, and some versions keep a syncobj object per VkSurfaceKHR until it is destroyed: two
 * VkSurfaceKHRs on one wl_surface were the protocol error already_exists that ended the program's
 * Wayland connection (bug 266). So a second D3D swapchain or device on a window (DXVK makes a surface
 * per presenter; Unity keeps its first swapchain alive after a display-mode switch, bug 282) presents
 * at once, like D3D's blt model on Windows: the subsurface that presents last is on top. A second
 * swapchain on the same VkSurfaceKHR is VK_ERROR_NATIVE_WINDOW_IN_USE_KHR (Mesa's and a Windows
 * driver's answer) unless it retires the first (oldSwapchain). Only local Wayland swapchains are
 * counted: a remote one has its own channel and no Mesa objects on our surfaces. */
static inline uint64_t vk_ns_bias_to_qpc(uint64_t ns, int64_t bias)
{
    int64_t total = (int64_t)ns + bias;
    return total > 0 ? (uint64_t)total / 100ull : 0;
}
static int64_t (*vk_raw_measure_hook)(int64_t *span_out) = NULL;
static int64_t vk_boottime_minus_mono_raw_measure(int64_t *span_out)
{
    if (__builtin_expect(vk_raw_measure_hook != NULL, 0)) return vk_raw_measure_hook(span_out);
    int64_t best_span = INT64_MAX, best_off = 0;
    for (int k = 0; k < 8; k++) {
        struct timespec r0, bt, r1;
        clock_gettime(CLOCK_MONOTONIC_RAW, &r0);
        clock_gettime(CLOCK_BOOTTIME, &bt);
        clock_gettime(CLOCK_MONOTONIC_RAW, &r1);
        int64_t t0 = (int64_t)r0.tv_sec * 1000000000LL + r0.tv_nsec;
        int64_t tb = (int64_t)bt.tv_sec * 1000000000LL + bt.tv_nsec;
        int64_t t1 = (int64_t)r1.tv_sec * 1000000000LL + r1.tv_nsec;
        int64_t span = t1 - t0;
        if (span >= 0 && span < best_span) {
            best_span = span;
            best_off = tb - (t0 + (span >> 1));
            if (best_span <= 2000LL) break;
        }
    }
    if (span_out) *span_out = best_span;
    return best_off;
}
struct vk_raw_bias_cache_t {
    uint32_t seq;
    int64_t off_ns;
    int64_t mono_ns;
    int64_t sbias_ns;
};
static vk_raw_bias_cache_t vk_raw_bias_cache;
static pthread_mutex_t vk_raw_bias_mu = PTHREAD_MUTEX_INITIALIZER;
static constexpr int64_t VK_RAW_MAX_BRACKET_NS = 20000LL;   /* 20 us: reject preempted bracket reads */
static __attribute__((noinline, cold)) int64_t vk_boottime_minus_mono_raw_refresh(void)
{
    tt::SysvScopedLock lk(vk_raw_bias_mu);
    struct timespec mt;
    clock_gettime(CLOCK_MONOTONIC, &mt);
    int64_t now_mono = (int64_t)mt.tv_sec * 1000000000LL + mt.tv_nsec;
    int64_t sbias = tt_suspend_bias_ns_at(now_mono);
    uint32_t s = __atomic_load_n(&vk_raw_bias_cache.seq, __ATOMIC_RELAXED);
    if (s && vk_raw_bias_cache.sbias_ns == sbias &&
        now_mono >= vk_raw_bias_cache.mono_ns && (now_mono - vk_raw_bias_cache.mono_ns) < 50000000LL)
        return vk_raw_bias_cache.off_ns;
    int64_t off = 0, span = INT64_MAX, sbias2 = sbias;
    bool stable = false;
    for (int tries = 0; tries < 4; tries++) {
        int64_t sbias1 = tt_suspend_bias_ns();
        off = vk_boottime_minus_mono_raw_measure(&span);
        clock_gettime(CLOCK_MONOTONIC, &mt);
        now_mono = (int64_t)mt.tv_sec * 1000000000LL + mt.tv_nsec;
        sbias2 = tt_suspend_bias_ns_at(now_mono);
        if (sbias1 == sbias2) { stable = true; break; }
    }
    if (!stable || span > VK_RAW_MAX_BRACKET_NS) {
        if (s && vk_raw_bias_cache.sbias_ns == sbias2)
            return vk_raw_bias_cache.off_ns;
        return off;
    }
    __atomic_store_n(&vk_raw_bias_cache.seq, s + 1u, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&vk_raw_bias_cache.off_ns, off, __ATOMIC_RELAXED);
    __atomic_store_n(&vk_raw_bias_cache.mono_ns, now_mono, __ATOMIC_RELAXED);
    __atomic_store_n(&vk_raw_bias_cache.sbias_ns, sbias2, __ATOMIC_RELAXED);
    uint32_t next = s + 2u;
    if (!next) next = 2u;
    __atomic_store_n(&vk_raw_bias_cache.seq, next, __ATOMIC_RELEASE);
    return off;
}
static inline int64_t vk_boottime_minus_mono_raw_ns(void)
{
    struct timespec mt;
    clock_gettime(CLOCK_MONOTONIC, &mt);
    int64_t now_mono = (int64_t)mt.tv_sec * 1000000000LL + mt.tv_nsec;
    int64_t sbias = tt_suspend_bias_ns_at(now_mono);
    for (int tries = 0; tries < 2; tries++) {
        uint32_t s1 = __atomic_load_n(&vk_raw_bias_cache.seq, __ATOMIC_ACQUIRE);
        if ((s1 & 1u) || !s1) break;
        int64_t off = __atomic_load_n(&vk_raw_bias_cache.off_ns, __ATOMIC_RELAXED);
        int64_t cm = __atomic_load_n(&vk_raw_bias_cache.mono_ns, __ATOMIC_RELAXED);
        int64_t cs = __atomic_load_n(&vk_raw_bias_cache.sbias_ns, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&vk_raw_bias_cache.seq, __ATOMIC_RELAXED) == s1) {
            if (cs == sbias && now_mono >= cm && (now_mono - cm) < 50000000LL)
                return off;
            break;
        }
    }
    return vk_boottime_minus_mono_raw_refresh();
}
static inline uint64_t vk_qpc_to_clock_ns(uint64_t qpc, int64_t bias)
{
    uint64_t boot_ns = qpc >= UINT64_MAX / 100ull ? UINT64_MAX : qpc * 100ull;
    if (bias >= 0) {
        uint64_t b = (uint64_t)bias;
        return boot_ns > b ? boot_ns - b : 1ull;
    }
    uint64_t mag = (uint64_t)(-(bias + 1)) + 1ull;
    return boot_ns > UINT64_MAX - mag ? UINT64_MAX : boot_ns + mag;
}
static inline uint64_t vk_qpc_to_mono_ns(uint64_t qpc)
{
    return vk_qpc_to_clock_ns(qpc, tt_suspend_bias_ns());
}
static inline uint64_t vk_qpc_to_mono_raw_ns(uint64_t qpc)
{
    return vk_qpc_to_clock_ns(qpc, vk_boottime_minus_mono_raw_ns());
}

struct wsi_chain { VkSwapchainKHR sc; VkDevice dev; VkSurfaceKHR surface; HWND hwnd; void *wls; struct tt_wl_child *child; uint32_t w, h, min_w, min_h, max_w, max_h; bool retired; bool has_qpc_dom; bool qpc_dom_is_raw; bool saw_rel_target; bool presented; bool dead_acquired; uint64_t qpc_dom_id;
    uint8_t d3d;            /* 1: DXVK, 2: VKD3D-Proton (whose images can be given back: unseen presents end here) */
    bool destroyed;         /* tt_vk_window_destroyed: stop new presents before tt_wl_destroy unmaps the surface */
    VkPresentModeKHR mode;
    int64_t due;            /* CLOCK_MONOTONIC ns: the refresh the last such present takes */
    uint64_t unseen_id;     /* the last present id that ended here */
    vk_gamma *gamma;        /* its ramp; NULL if created without gamma or HDR */
    bool gamma_no;          /* created with a ramp on, or HDR: a new swapchain would not get one either */
    bool dcomp_blend;       /* DirectComposition explicit blend (overrides glass/blt rules) */
    bool blt;               /* D3D9/D3D11 bit-block swapchain (D9-1 glass alpha eligible) */
    bool blend;             /* created with VK_COMPOSITE_ALPHA_PRE_MULTIPLIED_BIT_KHR */
    bool glass_dirty;       /* window glass toggled after creation: trigger VK_SUBOPTIMAL_KHR */
    uint8_t canceled;       /* WSI_PENDING canceled mid-create: 1=surface destroyed, 2=device destroyed */
    bool wl_presented;      /* Wayland content subsurface notified of first successful present */
};
static std::deque<wsi_chain> wsi_chains;
static unsigned wsi_chains_gen;
static uint32_t wsi_in_present;   /* bits 0..30: threads in local_queue_present; bit 31: a minimize/destroy waits */
static __thread uint32_t wsi_self_in_present;
static __attribute__((noinline, cold)) void wsi_wake_present_waiters(void)
{
    __atomic_and_fetch(&wsi_in_present, 0x7FFFFFFFu, __ATOMIC_RELEASE);
    syscall(SYS_futex, &wsi_in_present, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
}
static inline void wsi_leave_present(void)
{
    if (__builtin_expect(__atomic_sub_fetch(&wsi_in_present, 1u, __ATOMIC_RELEASE) == 0x80000000u, 0))
        wsi_wake_present_waiters();
}
static void wsi_present_unwind(void *p)
{
    if (!p) return;
    if (!tt_unwind_ending) wsi_self_in_present--;
    wsi_leave_present();
}
struct wsi_present_guard {
    bool active = true;
    tt::UnwindUndo undo;
    [[gnu::always_inline]] wsi_present_guard() : undo(nullptr, wsi_present_unwind, /*at_end=*/true)
    {
        vk_nosuspend ns;
        __atomic_add_fetch(&wsi_in_present, 1u, __ATOMIC_SEQ_CST);
        wsi_self_in_present++;
        undo.held((void *)(uintptr_t)1);
    }
    void leave()
    {
        if (active) {
            active = false;
            vk_nosuspend ns;
            undo.end();
            wsi_self_in_present--;
            wsi_leave_present();
        }
    }
    [[gnu::always_inline]] ~wsi_present_guard() { leave(); }
};
/* short holds only, never across the driver's create or destroy (a Mesa roundtrip a present of another
 * swapchain would wait for): a create reserves its slot as WSI_PENDING first, a destroy frees its slot
 * before the driver may hand the handle out again */
static pthread_mutex_t wsi_lock = PTHREAD_MUTEX_INITIALIZER;
static const VkSwapchainKHR WSI_PENDING = (VkSwapchainKHR)~0ull;
/* the swapchain whose wl_surface went on top at its last present: presenting it again changes nothing,
 * one relaxed load per frame. The slow path (wsi_presenting) runs under wsi_lock, and every change of a
 * window's content surfaces (a Vulkan surface or swapchain made or destroyed) clears it under wsi_lock. */
static VkSwapchainKHR wsi_top_sc;
static unsigned wsi_top_reparent_gen;
extern unsigned tt_wl_child_reparent_gen;   /* wayland_popup.cpp: bumped on child owner change */
static void wsi_top_changed(void) { tt::SysvScopedLock l(wsi_lock); __atomic_store_n(&wsi_top_sc, (VkSwapchainKHR)0, __ATOMIC_RELAXED); }
/* under wsi_lock: the live swapchain on `surface` other than `old` (NULL: none) */
static wsi_chain *wsi_owner(VkSurfaceKHR surface, VkDevice dev, VkSwapchainKHR old)
{
    for (auto &c : wsi_chains)
        if (c.sc && c.surface == surface && !c.retired && !(old && c.sc == old && c.dev == dev)) return &c;
    return NULL;
}
/*
 * A minimized window of Direct3D (GFX-1, GFX-20). Windows 11 goes on with a flip-model swapchain: S_OK, one refresh for each
 * Present with an interval, none for Present(0, 0), the size kept (q1440.pace11, pace12). With an extent of 0x0 DXVK and
 * VKD3D-Proton answer DXGI_STATUS_OCCLUDED at once. The blt model, for which that is right, DXVK answers before it calls Vulkan.
 * So the extent stays, and the frames end here instead of at the compositor, which need not ever answer for such a window:
 * wsi_unseen_present gives the image back, wsi_unseen_pace holds the next acquire until the refresh (the acquire: a present is
 * called under the queue's lock, where other threads want to submit). A child of a minimized window keeps 0x0: DXVK does not
 * see that as minimized.
 */
static bool wsi_any_unseen;   /* some present has ended here */
static inline bool wsi_is_unseen_win(uint8_t d3d, tt_window *w)
{
    if (!d3d || !w) return false;
    if (__atomic_load_n(&w->minimized, __ATOMIC_RELAXED)) return true;
    if (d3d < 2) return false;
    if (w->parent) {
        tt_window *top = vk_top_level(w);
        if (top && __atomic_load_n(&top->minimized, __ATOMIC_RELAXED)) return true;
    }
    LONG rw = __atomic_load_n(&w->client.right, __ATOMIC_RELAXED) - __atomic_load_n(&w->client.left, __ATOMIC_RELAXED);
    LONG rh = __atomic_load_n(&w->client.bottom, __ATOMIC_RELAXED) - __atomic_load_n(&w->client.top, __ATOMIC_RELAXED);
    return rw <= 0 || rh <= 0;
}
static inline bool wsi_unseen(const wsi_chain &c)
{
    return c.d3d && wsi_is_unseen_win(c.d3d, tt_window_get(c.hwnd));
}
/* Drain any in-flight local_queue_present before xdg_toplevel_set_minimized or tt_wl_destroy tells the
 * compositor to stop sending frame callbacks (PRE-4: without wp_fifo_v1 Mesa FIFO present waits forever). */
static __attribute__((noinline, cold)) void wsi_drain_in_flight(HWND destroyed_hwnd)
{
    if (wsi_self_in_present || !(__atomic_load_n(&wsi_in_present, __ATOMIC_SEQ_CST) & 0x7FFFFFFFu)) return;
    bool need = false;
    {
        tt::SysvScopedLock l(wsi_lock);
        for (const auto &c : wsi_chains) {
            if (!c.sc || c.sc == WSI_PENDING) continue;
            if (c.destroyed || (destroyed_hwnd && c.hwnd == destroyed_hwnd) || wsi_unseen(c)) { need = true; break; }
            tt_window *w = tt_window_get(c.hwnd);
            if (w) {
                tt_window *top = vk_top_level(w);
                if (__atomic_load_n(&w->minimized, __ATOMIC_RELAXED) || (top && __atomic_load_n(&top->minimized, __ATOMIC_RELAXED))) { need = true; break; }
            }
        }
    }
    if (!need) return;
    const int64_t deadline = tt_vblank_now() + 200000000LL;   /* 200 ms */
    for (;;) {
        uint32_t v = __atomic_load_n(&wsi_in_present, __ATOMIC_ACQUIRE);
        if (!(v & 0x7FFFFFFFu)) break;
        if (!(v & 0x80000000u)) {
            if (!__atomic_compare_exchange_n(&wsi_in_present, &v, v | 0x80000000u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                continue;
            v |= 0x80000000u;
        }
        int64_t now = tt_vblank_now();
        if (now >= deadline) break;
        int64_t rem = deadline - now;
        struct timespec ts = { (time_t)(rem / 1000000000LL), (long)(rem % 1000000000LL) };
        syscall(SYS_futex, &wsi_in_present, FUTEX_WAIT_PRIVATE, v, &ts, NULL, 0);
    }
}
static void wsi_window_destroying(HWND hwnd)
{
    bool any = false;
    {
        tt::SysvScopedLock l(wsi_lock);
        for (auto &c : wsi_chains)
            if (c.sc && c.hwnd == hwnd) { c.destroyed = true; any = true; }
    }
    if (any) {
        __atomic_add_fetch(&wsi_chains_gen, 1, __ATOMIC_SEQ_CST);
        wsi_drain_in_flight(hwnd);
    }
}
/* user32: a window was minimized or restored. The present path looks only when this has changed (wsi_mark_presented) */
void tt_vk_window_minimized(void)
{
    __atomic_add_fetch(&wsi_chains_gen, 1, __ATOMIC_SEQ_CST);
    wsi_drain_in_flight(NULL);
}
static __attribute__((noinline, cold)) bool wsi_unseen_extent(VkPhysicalDevice pd, VkSurfaceKHR s, tt_window *w, uint32_t *cw, uint32_t *ch)
{
    if (!surface_d3d(s) || !image_release_of(VK_NULL_HANDLE, pd)) return false;
    {
        tt::SysvScopedLock l(wsi_lock);
        wsi_chain *c = wsi_owner(s, VK_NULL_HANDLE, VK_NULL_HANDLE);
        if (c && !c->d3d) return false;   /* its device cannot give images back: its frames do not end here */
        if (c && c->w && c->h) { *cw = c->w; *ch = c->h; return true; }
    }
    if (__atomic_load_n(&w->minimized, __ATOMIC_RELAXED)) {
        RECT ins = {}, r = w->has_normal_rect ? w->normal_rect : w->rect;   /* no swapchain yet: the size it is restored to */
        if (!__atomic_load_n(&w->custom_frame, __ATOMIC_ACQUIRE)) tt_user32::frame_insets(w, &ins);
        *cw = (uint32_t)std::max(1L, (long)(r.right - r.left - ins.left - ins.right));
        *ch = (uint32_t)std::max(1L, (long)(r.bottom - r.top - ins.top - ins.bottom));
        return true;
    }
    LONG rw = __atomic_load_n(&w->client.right, __ATOMIC_RELAXED) - __atomic_load_n(&w->client.left, __ATOMIC_RELAXED);
    LONG rh = __atomic_load_n(&w->client.bottom, __ATOMIC_RELAXED) - __atomic_load_n(&w->client.top, __ATOMIC_RELAXED);
    *cw = rw > 0 ? (uint32_t)rw : 8u;   /* empty (0x0) window: Windows 11 26100 uses 8x8 (RUN25 HG) */
    *ch = rh > 0 ? (uint32_t)rh : 8u;
    return true;
}
static int vk_window_monitor(HWND hwnd)
{
    tt_window *top = hwnd ? vk_top_level(tt_window_get(hwnd)) : NULL;
    tt_wl_window *ww = top ? __atomic_load_n(&top->wl, __ATOMIC_ACQUIRE) : NULL;
    return ww ? std::max(tt_wl_window_monitor(ww), 0) : 0;
}
/* false: for wsi_extent_suboptimal, the swapchain stays as it is */
static __attribute__((noinline, cold)) bool wsi_unseen_pace(VkSwapchainKHR sc, HWND hwnd)
{
    int64_t due = 0;
    {
        tt::SysvScopedLock l(wsi_lock);
        for (const auto &c : wsi_chains) if (c.sc == sc) { due = c.due; break; }
    }
    if (tt_vblank_now() >= due) return false;
    const int mon = vk_window_monitor(hwnd);
    for (int64_t now; (now = tt_vblank_now()) < due;) tt_vblank_wait(mon, now);
    return false;
}
/* whether a wait for this present id is over: no frame of a minimized window has to reach the screen, none that ended here does */
static __attribute__((noinline, cold)) bool wsi_unseen_done(VkSwapchainKHR sc, VkDevice dev, uint64_t id)
{
    tt::SysvScopedLock l(wsi_lock);
    for (const auto &c : wsi_chains) if (c.sc == sc && c.dev == dev) return id <= c.unseen_id || wsi_unseen(c);
    return false;
}
/* TITANIA_DEBUG: for the first 4 swapchain recreations (oldSwapchain != NULL), log the full
 * create parameters, pNext chain sTypes, caller and recent Win32 relay calls to pinpoint loops */
static __attribute__((noinline)) void wsi_log_recreate(const VkSwapchainCreateInfoKHR *ci, const void *caller)
{
    static unsigned n, made;
    extern bool tt_trace_budget_of(unsigned *n, const char *what, unsigned first);
    unsigned k = __atomic_add_fetch(&made, 1, __ATOMIC_RELAXED);
    if (!tt_trace_budget_of(&n, "vkCreateSwapchainKHR recreate", 4)) return;
    char pnext[160] = "none";
    size_t pos = 0;
    int cnt = 0;
    for (const VkBaseInStructure *s = (const VkBaseInStructure *)ci->pNext; s && cnt < 12; cnt++) {
        VkBaseInStructure hdr;
        if (!vk_read_val(s, &hdr)) break;
        int w = snprintf(pnext + pos, sizeof pnext - pos, "%s%d", cnt ? "," : "", (int)hdr.sType);
        if (w <= 0 || (size_t)w >= sizeof pnext - pos) break;
        pos += (size_t)w;
        s = hdr.pNext;
    }
    char from[96];
    extern void tt_code_name(const void *pc, char *out, size_t n);
    extern void tt_relay_dump(int n);
    tt_code_name(caller, from, sizeof from);
    tt_log("vkCreateSwapchainKHR recreate #%u from %s: minImages=%u fmt=%d space=%d alpha=%#x transform=%#x flags=%#x pNext=[%s]\n",
           k, from, ci->minImageCount, (int)ci->imageFormat, (int)ci->imageColorSpace,
           (unsigned)ci->compositeAlpha, (unsigned)ci->preTransform, (unsigned)ci->flags, pnext);
    tt_relay_dump(24);
}
static bool wsi_gamma_possible(VkDevice dev, const VkSwapchainCreateInfoKHR *ci);   /* below: they need the device's record */
static vk_gamma *wsi_gamma_new(VkDevice dev, const VkSwapchainCreateInfoKHR *ci, VkSwapchainKHR sc);
/* vkCreateSwapchainKHR on a window of this process (both architectures) */
/* Clear Wayland presented/opaque state and flush deferred GDI if no live swapchain still owns wls.
 * Called with wsi_lock held (lock order: wsi_lock -> tt_wl_lock). */
extern void tt_wl_vulkan_set_presented(struct tt_wl_window *ww, void *wls, bool presented);
static void wsi_clear_wl_if_idle_locked(HWND hwnd, void *wls)
{
    if (!wls) return;
    for (const auto &c : wsi_chains)
        if (c.sc && !c.destroyed && c.wls == wls) return;   /* replacement swapchain (e.g. oldSwapchain recreate) owns wls */
    tt_window *top = vk_top_level(tt_window_get(hwnd));
    tt_wl_window *ww = top ? __atomic_load_n(&top->wl, __ATOMIC_ACQUIRE) : NULL;
    if (ww) tt_wl_vulkan_set_presented(ww, wls, false);
}
static VkResult wsi_create_swapchain(VkDevice dev, const VkSwapchainCreateInfoKHR *ci, VkSwapchainKHR *out, const void *caller, bool blend, bool blt = false, bool dcomp_blend = false)
{
    VkSwapchainCreateInfoKHR ci_snap;
    if (!ci || !out || !tt_peek_copy(&ci_snap, ci, sizeof ci_snap)) return VK_ERROR_INITIALIZATION_FAILED;
    if (!vk_can_write(out, sizeof *out)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    ci = &ci_snap;
    PFN_vkCreateSwapchainKHR real_cs = __atomic_load_n(&tt_real_vkCreateSwapchainKHR, __ATOMIC_ACQUIRE);
    void *wls = NULL; HWND hwnd = NULL; struct tt_wl_child *child = NULL;
    uint32_t min_w = 0, min_h = 0, max_w = 0, max_h = 0;
    surface_get_info(ci->surface, &wls, &hwnd, &child, &min_w, &min_h, &max_w, &max_h);
    if (surface_is_windowless(ci->surface)) return VK_ERROR_INITIALIZATION_FAILED;
    if (!wls) {
        if (!hwnd) {
            VkSwapchainKHR sc_local = VK_NULL_HANDLE;
            VkResult r;
            { vk_nosuspend ns; r = real_cs(dev, ci, NULL, &sc_local); }
            if (r == VK_SUCCESS && !tt_poke_copy(out, &sc_local, sizeof sc_local)) {
                if (auto dfn = __atomic_load_n(&tt_real_vkDestroySwapchainKHR, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; dfn(dev, sc_local, NULL); }
                return VK_ERROR_OUT_OF_HOST_MEMORY;
            }
            return r;
        }
    }
    wsi_chain *slot = NULL;
    vk_gamma *evicted = NULL;
    const uint8_t d3d = image_release_of(dev, VK_NULL_HANDLE) ? surface_d3d(ci->surface) : 0;
    {
        tt::SysvScopedLock l(wsi_lock);
        if (wsi_chain *o = wsi_owner(ci->surface, dev, ci->oldSwapchain)) {
            TT_TRACE("vkCreateSwapchainKHR(surface %#llx, hwnd %p): swapchain %#llx owns the surface -> NATIVE_WINDOW_IN_USE\n",
                     (unsigned long long)ci->surface, hwnd, (unsigned long long)o->sc);
            return VK_ERROR_NATIVE_WINDOW_IN_USE_KHR;
        }
        /* the old swapchain is retired whether or not the new one is made (Vulkan spec) */
        if (ci->oldSwapchain && ci->oldSwapchain != WSI_PENDING)
            for (auto &c : wsi_chains) if (c.sc == ci->oldSwapchain && c.dev == dev) c.retired = true;
        /* (a leaked swapchain's slot is reused once its window goes, unless it presents to a kept
         * surface of that window: wsi_window_gone must still find it) */
        for (auto &c : wsi_chains) if (!c.sc) { slot = &c; break; }
        bool slot_evicted = false;
        if (!slot)
            for (auto &c : wsi_chains)
                if (c.sc != WSI_PENDING && !tt_window_get(c.hwnd) && !(c.wls && tt_wl_vulkan_surface_dead(c.wls))) { slot = &c; evicted = c.gamma; slot_evicted = true; break; }
        if (!slot) {
            if (!tt::try_deque_push_ok(wsi_chains)) return VK_ERROR_OUT_OF_HOST_MEMORY;
            wsi_chains.emplace_back();   /* std::deque never invalidates pointers to existing elements */
            slot = &wsi_chains.back();
        }
        *slot = { WSI_PENDING, dev, ci->surface, hwnd, wls, child, ci->imageExtent.width, ci->imageExtent.height, min_w, min_h, max_w, max_h, false, false, false, false, false, false, 0, d3d, false, ci->presentMode, 0, 0, NULL, false, dcomp_blend, blt, blend, false, 0, (!wls || child != NULL) };
        if (slot_evicted) __atomic_add_fetch(&wsi_chains_gen, 1, __ATOMIC_RELEASE);
    }
    if (__builtin_expect(evicted != NULL, 0)) vk_gamma_free(evicted);
    VkSwapchainCreateInfoKHR local_ci;
    const VkSwapchainCreateInfoKHR *pass_ci = ci;
    if (ci->imageExtent.width == 0 || ci->imageExtent.height == 0) {
        /* Minimized Win32 HWNDs report 0x0 extent and Windows ICDs still succeed on 0x0 swapchain
         * creation, whereas Mesa Wayland WSI calls wl_shm_create_pool(size=0) -> fatal EPROTO. */
        local_ci = *ci;
        if (local_ci.imageExtent.width == 0) local_ci.imageExtent.width = min_w ? min_w : 1u;
        if (local_ci.imageExtent.height == 0) local_ci.imageExtent.height = min_h ? min_h : 1u;
        pass_ci = &local_ci;
    }
    if (blend) {
        if (pass_ci == ci) local_ci = *ci;
        local_ci.compositeAlpha = VK_COMPOSITE_ALPHA_PRE_MULTIPLIED_BIT_KHR;
        pass_ci = &local_ci;
    }
    const bool gamma_takes = vk_gamma_takes(ci), gamma_on = __builtin_expect(__atomic_load_n(&tt_gamma_on, __ATOMIC_ACQUIRE), 0) && gamma_takes;
    bool gamma = false;
    if (gamma_on && slot) {
        vk_nosuspend ns;
        if (wsi_gamma_possible(dev, ci)) {
            if (pass_ci == ci) local_ci = *ci;
            local_ci.imageUsage |= VK_GAMMA_USAGE;
            pass_ci = &local_ci;
            gamma = true;
        }
    }
    VkSwapchainKHR sc_local = VK_NULL_HANDLE;
    VkResult r;
    { vk_nosuspend ns; r = real_cs(dev, pass_ci, NULL, &sc_local); }
    bool pre_canceled = false;
    if (gamma && r == VK_SUCCESS && slot) {
        tt::SysvScopedLock l(wsi_lock);
        pre_canceled = slot->canceled != 0;
    }
    vk_gamma *ramp = NULL;
    if (gamma && r == VK_SUCCESS && !pre_canceled) { vk_nosuspend ns; ramp = wsi_gamma_new(dev, pass_ci, sc_local); }
    uint8_t canceled = 0;
    if (slot) {
        tt::SysvScopedLock l(wsi_lock);
        canceled = slot->canceled;
        if (canceled || r != VK_SUCCESS) {
            *slot = {};
            if (!canceled && wls && !child) wsi_clear_wl_if_idle_locked(hwnd, wls);
        } else {
            slot->gamma = ramp;
            slot->gamma_no = gamma_on || !gamma_takes;
            slot->sc = sc_local;
        }
        __atomic_add_fetch(&wsi_chains_gen, 1, __ATOMIC_RELEASE);
    }
    if (!canceled && r == VK_SUCCESS && hwnd) {
        tt_window *top = vk_top_level(tt_window_get(hwnd));
        if (tt_wl_window *ww = top ? __atomic_load_n(&top->wl, __ATOMIC_ACQUIRE) : NULL)
            tt_wl_vrr_rearm_window(ww);
    }
    if (canceled) {
        if (canceled == 1) {
            if (ramp) vk_gamma_free(ramp);
            vk_nosuspend ns;
            if (r == VK_SUCCESS && sc_local != VK_NULL_HANDLE)
                if (auto dfn = __atomic_load_n(&tt_real_vkDestroySwapchainKHR, __ATOMIC_ACQUIRE)) dfn(dev, sc_local, NULL);
        } else if (ramp) {
            vk_gamma_unref(ramp);
        }
        return canceled == 2 ? VK_ERROR_DEVICE_LOST : VK_ERROR_SURFACE_LOST_KHR;
    }
    if (r == VK_SUCCESS && !tt_poke_copy(out, &sc_local, sizeof sc_local)) {
        vk_gamma *drop_ramp = slot ? NULL : ramp;
        if (slot) {
            tt::SysvScopedLock l(wsi_lock);
            if (slot->sc == sc_local && slot->dev == dev) { drop_ramp = slot->gamma; *slot = {}; }
            if (wls && !child) wsi_clear_wl_if_idle_locked(hwnd, wls);
            __atomic_add_fetch(&wsi_chains_gen, 1, __ATOMIC_RELEASE);
        }
        if (drop_ramp) vk_gamma_free(drop_ramp);
        {
            vk_nosuspend ns;
            if (auto dfn = __atomic_load_n(&tt_real_vkDestroySwapchainKHR, __ATOMIC_ACQUIRE)) dfn(dev, sc_local, NULL);
        }
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    if (r == VK_SUCCESS && wls) {
        tt_window *top = vk_top_level(tt_window_get(hwnd));
        tt_wl_window *ww = top ? __atomic_load_n(&top->wl, __ATOMIC_ACQUIRE) : NULL;
        if (ww) tt_wl_vulkan_set_opaque(ww, wls, pass_ci->compositeAlpha == VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR);
    }
    if (__builtin_expect(tt_debug, 0)) {   /* a recreation loop shows as a stream of these: the extent against the window's client size and state */
        tt_window *w = tt_window_get(hwnd);
        tt_log("vkCreateSwapchainKHR(surface %#llx, hwnd %p, old %#llx, mode %d, extent %ux%u, client %dx%d, fullscreen %d) -> %d, swapchain %#llx\n",
               (unsigned long long)ci->surface, hwnd, (unsigned long long)ci->oldSwapchain, ci->presentMode, ci->imageExtent.width, ci->imageExtent.height,
               w ? (int)(w->client.right - w->client.left) : -1, w ? (int)(w->client.bottom - w->client.top) : -1, w ? (int)w->fullscreen : -1,
               r, r == VK_SUCCESS ? (unsigned long long)sc_local : 0ull);
        if (ci->oldSwapchain != VK_NULL_HANDLE) wsi_log_recreate(ci, caller);
    }
    return r;
}
extern unsigned tt_wl_wsi_dead_gen;   /* wayland_popup.cpp: bumped for every surface kept dead */
/* vkDestroySwapchainKHR of a swapchain on a window of this process */
static void wsi_destroy_swapchain(VkDevice dev, VkSwapchainKHR s)
{
    vk_gamma *ramp = NULL;
    HWND hwnd = NULL;
    void *wls = NULL;
    struct tt_wl_child *child = NULL;
    if (s && s != WSI_PENDING) {
        tt::SysvScopedLock l(wsi_lock);
        for (auto &c : wsi_chains)
            if (c.sc == s && c.dev == dev) {
                ramp = c.gamma;
                if (!c.destroyed) { hwnd = c.hwnd; wls = c.wls; child = c.child; }
                c = {};
            }
        __atomic_store_n(&wsi_top_sc, (VkSwapchainKHR)0, __ATOMIC_RELAXED);
        __atomic_add_fetch(&wsi_chains_gen, 1, __ATOMIC_RELEASE);
        __atomic_add_fetch(&tt_wl_wsi_dead_gen, 1, __ATOMIC_RELEASE);   /* (a reused handle is no longer "found alive") */
    }
    if (__builtin_expect(ramp != NULL, 0)) vk_gamma_free(ramp);
    {
        vk_nosuspend ns;
        __atomic_load_n(&tt_real_vkDestroySwapchainKHR, __ATOMIC_ACQUIRE)(dev, s, NULL);
    }
    if (wls && !child) {
        tt::SysvScopedLock l(wsi_lock);
        wsi_clear_wl_if_idle_locked(hwnd, wls);
    }
}
/* the ramps of swapchains that are forgotten without their vkDestroySwapchainKHR */
static void wsi_free_ramps(VkDevice dev, VkSurfaceKHR s)
{
    std::vector<vk_gamma *> ramps;
    for (;;) {
        ramps.clear();
        vk_gamma *one = NULL;
        bool more = false;
        {
            tt::SysvScopedLock l(wsi_lock);
            for (auto &c : wsi_chains) {
                if (!c.gamma || !((dev && c.dev == dev) || (s && c.surface == s))) continue;
                if (tt::try_vec_grow(ramps, ramps.size() + 1u)) {
                    ramps.push_back(c.gamma);
                    c.gamma = NULL;
                } else if (ramps.empty() && !one) {
                    one = c.gamma;
                    c.gamma = NULL;
                } else {
                    more = true;
                    break;
                }
            }
            if (!ramps.empty() || one) __atomic_add_fetch(&wsi_chains_gen, 1, __ATOMIC_RELEASE);
        }
        if (one) vk_gamma_free(one);
        for (vk_gamma *g : ramps) vk_gamma_free(g);
        if (!more) break;
    }
}
static void wsi_device_destroyed(VkDevice dev)
{
    wsi_free_ramps(dev, VK_NULL_HANDLE);
    tt::SysvScopedLock l(wsi_lock);
    struct cleared_surf { HWND hwnd; void *wls; };
    std::vector<cleared_surf> cleared;
    for (auto &c : wsi_chains) {
        if (!c.sc || c.dev != dev) continue;
        if (c.wls && !c.child && !c.destroyed && tt::try_vec_grow(cleared, cleared.size() + 1))
            cleared.push_back({ c.hwnd, c.wls });
        if (c.sc == WSI_PENDING) { c.destroyed = true; c.retired = true; c.canceled = 2; }
        else c = {};
    }
    for (const auto &s : cleared)
        wsi_clear_wl_if_idle_locked(s.hwnd, s.wls);
    __atomic_store_n(&wsi_top_sc, (VkSwapchainKHR)0, __ATOMIC_RELAXED);
    __atomic_add_fetch(&wsi_chains_gen, 1, __ATOMIC_RELEASE);
    __atomic_add_fetch(&tt_wl_wsi_dead_gen, 1, __ATOMIC_RELEASE);
}
static void wsi_surface_destroyed(VkSurfaceKHR s)
{
    wsi_free_ramps(VK_NULL_HANDLE, s);
    tt::SysvScopedLock l(wsi_lock);
    bool any = false;
    for (auto &c : wsi_chains) {
        if (!c.sc || c.surface != s) continue;
        if (c.sc == WSI_PENDING) {
            c.destroyed = true; c.retired = true;
            if (!c.canceled) c.canceled = 1;
        } else {
            c = {};
        }
        any = true;
    }
    if (any) {
        __atomic_store_n(&wsi_top_sc, (VkSwapchainKHR)0, __ATOMIC_RELAXED);
        __atomic_add_fetch(&wsi_chains_gen, 1, __ATOMIC_RELEASE);
        __atomic_add_fetch(&tt_wl_wsi_dead_gen, 1, __ATOMIC_RELEASE);
    }
}
/* Wayland wl_surface / headless surfaces carry no intrinsic size, so Mesa WSI keeps returning
 * VK_SUCCESS after SetWindowPos / ChangeDisplaySettings resizes the HWND. Compare the swapchain's
 * imageExtent against the HWND's live client size on a zero-lock TLS hot path. */
static __thread struct { VkSwapchainKHR sc; VkDevice dev; HWND hwnd; uint32_t w, h, min_w, min_h, max_w, max_h; unsigned gen; bool presented /* and seen */; uint8_t d3d; bool glass_dirty; int slot; bool has_gamma; bool gamma_no; bool has_qpc_dom; bool qpc_dom_is_raw; bool saw_rel; uint64_t qpc_dom_id; } wsi_ext_cache;
static __attribute__((noinline, cold)) void wsi_extent_cache_fill(VkSwapchainKHR sc, VkDevice dev)
{
    HWND hwnd = NULL;
    VkDevice matched_dev = dev;
    uint32_t w = 0, h = 0, min_w = 0, min_h = 0, max_w = 0, max_h = 0;
    bool presented = false, glass_dirty = false, has_gamma = false, gamma_no = false, has_qpc_dom = false, qpc_dom_is_raw = false, saw_rel = false;
    uint64_t qpc_dom_id = 0;
    uint8_t d3d = 0;
    int slot = -1;
    unsigned gen;
    {
        tt::SysvScopedLock l(wsi_lock);
        gen = __atomic_load_n(&wsi_chains_gen, __ATOMIC_RELAXED);
        for (size_t k = 0; k < wsi_chains.size(); k++) {
            const auto &c = wsi_chains[k];
            if (c.sc == sc && (!dev || c.dev == dev)) {
                matched_dev = c.dev;
                hwnd = c.hwnd; w = c.w; h = c.h;
                min_w = c.min_w; min_h = c.min_h; max_w = c.max_w; max_h = c.max_h;
                presented = c.presented && c.wl_presented && !c.destroyed && !wsi_unseen(c); d3d = c.d3d; glass_dirty = c.glass_dirty;
                slot = (int)k; has_gamma = c.gamma != NULL; gamma_no = c.gamma_no;
                has_qpc_dom = c.has_qpc_dom; qpc_dom_is_raw = c.qpc_dom_is_raw; saw_rel = c.saw_rel_target; qpc_dom_id = c.qpc_dom_id;
                break;
            }
        }
    }
    wsi_ext_cache = { sc, matched_dev, hwnd, w, h, min_w, min_h, max_w, max_h, gen, presented, d3d, glass_dirty, slot, has_gamma, gamma_no,
                      has_qpc_dom, qpc_dom_is_raw, saw_rel, qpc_dom_id };
}
/* wsi_ext_cache for sc, filled again when it holds another chain or the chains changed; false: no chain of ours */
static inline bool wsi_cache_of(VkSwapchainKHR sc)
{
    if (!sc) return false;
    if (__builtin_expect(wsi_ext_cache.sc != sc || wsi_ext_cache.gen != __atomic_load_n(&wsi_chains_gen, __ATOMIC_ACQUIRE), 0))
        wsi_extent_cache_fill(sc, VK_NULL_HANDLE);
    return wsi_ext_cache.slot >= 0;
}
static void wsi_refresh_glass_blend(HWND h, bool blt_update, bool blt_val)
{
    if (!h) return;
    if (!blt_update && __atomic_load_n(&blt_hwnds_live, __ATOMIC_ACQUIRE) == 0) return;
    tt_window *w = tt_window_get(h);
    bool glass = w && tt_window_glass(w) != 0;
    tt::SysvScopedLock l(wsi_lock);
    bool bumped = false;
    for (auto &c : wsi_chains) {
        if (c.sc && c.sc != WSI_PENDING && !c.retired && c.hwnd == h && !c.dcomp_blend) {
            if (blt_update) c.blt = blt_val;
            if (c.blt || blt_update) {
                bool want = c.blt && glass;
                bool dirty = (c.blend != want);
                if (c.glass_dirty != dirty) {
                    c.glass_dirty = dirty;
                    bumped = true;
                }
            }
        }
    }
    if (bumped) __atomic_add_fetch(&wsi_chains_gen, 1, __ATOMIC_RELEASE);
}
void tt_vk_glass_changed(HWND h) { wsi_refresh_glass_blend(h, false, false); }
/* -1 first present (needs Wayland notify after real_fn), 0 normal, 1 unseen, 2 destroyed */
static __attribute__((noinline, cold)) int wsi_mark_presented_slow(const VkSwapchainKHR *scs, uint32_t n)
{
    if (!n || !vk_can_read_array(scs, n)) return 0;
    int mode = 0;
    bool need_wl_pres = false;
    tt::guest_array<VkSwapchainKHR, 64> local_scs(n);
    if (!local_scs.p || !local_scs.read(scs, n)) return 0;
    {
        tt::SysvScopedLock l(wsi_lock);
        for (uint32_t i = 0; i < n; i++) {
            if (!local_scs.p[i] || local_scs.p[i] == WSI_PENDING) continue;
            for (auto &c : wsi_chains)
                if (c.sc == local_scs.p[i]) {
                    c.presented = true;
                    if (c.destroyed) mode = 2;
                    else if (mode == 0 && n == 1 && wsi_unseen(c)) mode = 1;
                    else if (!c.wl_presented) need_wl_pres = true;
                    break;
                }
        }
    }
    if (mode == 0 && need_wl_pres) mode = -1;
    if (n == 1 && local_scs.p[0] == wsi_ext_cache.sc) wsi_ext_cache.presented = (mode == 0);
    return mode;
}
/* Cold first-present transition: notify Wayland once real vkQueuePresentKHR actually attached a buffer. */
static __attribute__((noinline, cold)) void wsi_notify_wl_presented(const VkPresentInfoKHR *pi, VkResult res)
{
    if (!pi || !pi->swapchainCount || !pi->pSwapchains) return;
    if (res != VK_SUCCESS && res != VK_SUBOPTIMAL_KHR && !pi->pResults) return;
    uint32_t cnt = pi->swapchainCount;
    if (!vk_can_read_array(pi->pSwapchains, cnt) ||
        (pi->pResults && !vk_can_read_array(pi->pResults, cnt)))
        return;
    tt::guest_array<VkSwapchainKHR, 8> scs(cnt);
    tt::guest_array<VkResult, 8> results(pi->pResults ? cnt : 0);
    if (!scs.p || !scs.read(pi->pSwapchains, cnt)) return;
    if (pi->pResults && (!results.p || !results.read(pi->pResults, cnt))) return;
    bool single_ok = false;
    {
        tt::SysvScopedLock l(wsi_lock);
        for (uint32_t i = 0; i < cnt; i++) {
            VkResult ri = pi->pResults ? results.p[i] : res;
            if (ri != VK_SUCCESS && ri != VK_SUBOPTIMAL_KHR) continue;
            for (auto &c : wsi_chains) {
                if (c.sc == scs.p[i] && !c.destroyed) {
                    if (!c.wl_presented) {
                        c.wl_presented = true;
                        if (c.wls && !c.child) {
                            tt_window *top = vk_top_level(tt_window_get(c.hwnd));
                            tt_wl_window *ww = top ? __atomic_load_n(&top->wl, __ATOMIC_ACQUIRE) : NULL;
                            if (ww) tt_wl_vulkan_set_presented(ww, c.wls, true);
                        }
                    }
                    if (cnt == 1) single_ok = true;
                    break;
                }
            }
        }
    }
    if (single_ok && scs.p[0] == wsi_ext_cache.sc &&
        wsi_ext_cache.gen == __atomic_load_n(&wsi_chains_gen, __ATOMIC_ACQUIRE))
        wsi_ext_cache.presented = true;
}
static inline int wsi_mark_presented(const VkSwapchainKHR *scs, uint32_t n)
{
    if (!n || !scs) return 0;
    VkSwapchainKHR sc0 = VK_NULL_HANDLE;
    if (n == 1 && vk_read_val(scs, &sc0) &&
        sc0 == wsi_ext_cache.sc && wsi_ext_cache.presented &&
        wsi_ext_cache.gen == __atomic_load_n(&wsi_chains_gen, __ATOMIC_ACQUIRE))
        return 0;
    return wsi_mark_presented_slow(scs, n);
}
static inline bool wsi_extent_suboptimal(VkSwapchainKHR sc, VkDevice dev = VK_NULL_HANDLE, bool pace = false)
{
    if (!sc) return false;
    unsigned gen = __atomic_load_n(&wsi_chains_gen, __ATOMIC_ACQUIRE);
    if (__builtin_expect(wsi_ext_cache.sc != sc || (dev && wsi_ext_cache.dev != dev) || wsi_ext_cache.gen != gen, 0))
        wsi_extent_cache_fill(sc, dev);
    if (!wsi_ext_cache.hwnd) return false;
    if (__builtin_expect(wsi_ext_cache.glass_dirty, 0)) return true;
    tt_window *win = tt_window_get(wsi_ext_cache.hwnd);
    if (!win) return false;
    if (__atomic_load_n(&win->minimized, __ATOMIC_RELAXED))
        return wsi_ext_cache.d3d ? (pace && wsi_unseen_pace(sc, wsi_ext_cache.hwnd)) : wsi_ext_cache.w != 0 || wsi_ext_cache.h != 0;
    if (win->parent) {
        tt_window *top = vk_top_level(win);
        if (top && __atomic_load_n(&top->minimized, __ATOMIC_RELAXED))
            return wsi_ext_cache.d3d >= 2 ? (pace && wsi_unseen_pace(sc, wsi_ext_cache.hwnd)) : wsi_ext_cache.w != 0 || wsi_ext_cache.h != 0;
    }
    LONG rw = __atomic_load_n(&win->client.right, __ATOMIC_RELAXED) - __atomic_load_n(&win->client.left, __ATOMIC_RELAXED);
    LONG rh = __atomic_load_n(&win->client.bottom, __ATOMIC_RELAXED) - __atomic_load_n(&win->client.top, __ATOMIC_RELAXED);
    if (rw <= 0 || rh <= 0) {
        if (wsi_ext_cache.d3d >= 2) {
            wsi_ext_cache.presented = false;   /* resize to 0x0 without minimize: next present goes to wsi_unseen_present */
            return pace && wsi_unseen_pace(sc, wsi_ext_cache.hwnd);
        }
        return false;
    }
    uint32_t cw = (uint32_t)rw, ch = (uint32_t)rh;
    if (wsi_ext_cache.min_w && cw < wsi_ext_cache.min_w) cw = wsi_ext_cache.min_w;
    if (wsi_ext_cache.min_h && ch < wsi_ext_cache.min_h) ch = wsi_ext_cache.min_h;
    if (wsi_ext_cache.max_w && cw > wsi_ext_cache.max_w) cw = wsi_ext_cache.max_w;
    if (wsi_ext_cache.max_h && ch > wsi_ext_cache.max_h) ch = wsi_ext_cache.max_h;
    return cw != wsi_ext_cache.w || ch != wsi_ext_cache.h;
}
/* vkQueuePresentKHR while some window has more than one Vulkan surface: each presenting swapchain's
 * wl_surface goes on top of its window's content surfaces (a no-op when it is there already) */
static __attribute__((noinline)) void wsi_presenting(const VkPresentInfoKHR *pi)
{
    VkPresentInfoKHR info;
    if (!vk_read_val(pi, &info)) return;
    uint32_t n = info.swapchainCount;
    if (!n || !vk_can_read_array(info.pSwapchains, n)) return;
    tt::guest_array<VkSwapchainKHR, 64> scs(n);
    if (!scs.p || !scs.read(info.pSwapchains, n)) return;
    tt::SysvScopedLock l(wsi_lock);   /* (rare: a presenter change; also orders the wsi_top_sc store after the raise) */
    unsigned rgen = __atomic_load_n(&tt_wl_child_reparent_gen, __ATOMIC_ACQUIRE);
    bool all_attached = true;
    for (uint32_t i = 0; i < n; i++) {
        HWND hwnd = NULL; void *wls = NULL; struct tt_wl_child *child = NULL;
        for (auto &c : wsi_chains) if (c.sc == scs.p[i]) { hwnd = c.hwnd; wls = c.wls; child = c.child; break; }
        tt_window *w = wls ? tt_window_get(hwnd) : NULL;
        tt_window *top = vk_top_level(w);
        tt_wl_window *ww = top ? __atomic_load_n(&top->wl, __ATOMIC_ACQUIRE) : NULL;
        if (child) {
            if (!ww) all_attached = false;
            tt_wl_child_presented(child, ww);
        } else if (ww) tt_wl_vulkan_presented(ww, wls);
    }
    if (n == 1 && all_attached) {
        __atomic_store_n(&wsi_top_reparent_gen, rgen, __ATOMIC_RELAXED);
        __atomic_store_n(&wsi_top_sc, scs.p[0], __ATOMIC_RELAXED);
    } else {
        __atomic_store_n(&wsi_top_sc, (VkSwapchainKHR)0, __ATOMIC_RELAXED);
    }
}
/* the present hot path: nothing unless some window has several Vulkan surfaces and this present is not
 * the last one's again */
static inline void wsi_present_check(const VkPresentInfoKHR *pi, const VkPresentInfoKHR &pi_hdr)
{
    if (__builtin_expect(tt_wl_vulkan_stacked(), 0)) {
        VkSwapchainKHR sc0 = VK_NULL_HANDLE;
        if (!(pi_hdr.swapchainCount == 1 && pi_hdr.pSwapchains &&
              vk_read_val(pi_hdr.pSwapchains, &sc0) &&
              sc0 == __atomic_load_n(&wsi_top_sc, __ATOMIC_RELAXED) &&
              __atomic_load_n(&tt_wl_child_reparent_gen, __ATOMIC_ACQUIRE) == __atomic_load_n(&wsi_top_reparent_gen, __ATOMIC_RELAXED)))
            wsi_presenting(pi);
    }
}
/* a swapchain whose window was destroyed under it (DestroyWindow before the swapchain, see
 * tt_wl_vulkan_surface_dead): Windows drivers report the surface lost; Mesa, given the present, would
 * wait for frame callbacks of an unmapped surface */
static __thread struct { VkSwapchainKHR sc; VkDevice dev; unsigned gen; } wsi_alive;   /* this thread's swapchain last found alive, and when */
static VKT_WINAPI __attribute__((noinline, cold)) bool wsi_window_gone_slow(const VkSwapchainKHR *scs, uint32_t n, unsigned gen, VkDevice dev, bool for_acquire);
/* (bug: one kept dead surface in the process sent every present and acquire through wsi_lock and tt_wl_lock) */
static inline bool wsi_window_gone(const VkSwapchainKHR *scs, uint32_t n, VkDevice dev = VK_NULL_HANDLE, bool for_acquire = false)
{
    unsigned gen = __atomic_load_n(&tt_wl_wsi_dead_gen, __ATOMIC_ACQUIRE);
    VkSwapchainKHR sc0 = VK_NULL_HANDLE;
    if (n == 1 && vk_read_val(scs, &sc0) && sc0 == wsi_alive.sc && (!dev || wsi_alive.dev == dev) && gen == wsi_alive.gen) return false;   /* no surface died since */
    return wsi_window_gone_slow(scs, n, gen, dev, for_acquire);
}
static VKT_WINAPI __attribute__((noinline, cold)) bool wsi_window_gone_slow(const VkSwapchainKHR *scs, uint32_t n, unsigned gen, VkDevice dev, bool for_acquire)
{
    if (!n || !vk_can_read_array(scs, n)) return false;
    tt::guest_array<VkSwapchainKHR, 64> local_scs(n);
    if (!local_scs.p || !local_scs.read(scs, n)) return false;
    VkDevice matched_dev = dev;
    bool any_dead_allowed = false;
    {
        tt::SysvScopedLock l(wsi_lock);   /* (lock order wsi_lock -> wl.lock, as in wsi_presenting) */
        for (uint32_t i = 0; i < n; i++)
            for (auto &c : wsi_chains)
                if (c.sc == local_scs.p[i] && (!dev || c.dev == dev)) {
                    if (c.wls && tt_wl_vulkan_surface_dead(c.wls)) {
                        if (for_acquire && !c.presented && !c.dead_acquired) {
                            /* Never presented yet: images are locally free in Mesa (cannot block on
                             * compositor callbacks); allow one acquire so callers waiting on its
                             * fence match Windows WDDM instead of hanging. */
                            c.dead_acquired = true;
                            any_dead_allowed = true;
                            break;
                        }
                        return true;
                    }
                    if (n == 1) matched_dev = c.dev;
                    break;
                }
    }
    if (n == 1 && !any_dead_allowed) { wsi_alive.sc = local_scs.p[0]; wsi_alive.dev = matched_dev; wsi_alive.gen = gen; }
    return false;
}
/* the present of such a swapchain: its waits still run and its present fences still signal (Vulkan
 * spec: a present that fails with VK_ERROR_SURFACE_LOST_KHR is still enqueued). shortcut: a present
 * of several swapchains with one dead loses them all; DXVK and VKD3D-Proton present one at a time.
 * sems_waited: a submission already consumed the wait semaphores (only the present fences are left). */
static __attribute__((noinline, cold)) VkResult wsi_lost_present(VkQueue q, const VkPresentInfoKHR *pi, bool sems_waited = false,
                                                                 VkResult r = VK_ERROR_SURFACE_LOST_KHR, bool write_results = true)
{
    VkPresentInfoKHR pi_copy = {};
    if (!vk_read_val(pi, &pi_copy))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    wsi_mark_presented_slow(pi_copy.pSwapchains, pi_copy.swapchainCount);
    VkSwapchainPresentFenceInfoKHR pf_copy = {};
    bool have_pf = false;
    const VkBaseInStructure *pslow = (const VkBaseInStructure *)pi_copy.pNext;
    const VkBaseInStructure *pfast = pslow;
    bool padv = false;
    while (pfast) {
        VkBaseInStructure hdr;
        if (!vk_read_val(pfast, &hdr)) break;
        if (hdr.sType == VK_STRUCTURE_TYPE_SWAPCHAIN_PRESENT_FENCE_INFO_KHR) {
            if (vk_read_val((const VkSwapchainPresentFenceInfoKHR *)pfast, &pf_copy))
                have_pf = true;
        }
        pfast = hdr.pNext;
        if (padv && pslow) {
            VkBaseInStructure shdr;
            if (!vk_read_val(pslow, &shdr)) break;
            pslow = shdr.pNext;
            if (pfast && pfast == pslow) break;
        }
        padv = !padv;
    }
    uint32_t ns = sems_waited ? 0 : pi_copy.waitSemaphoreCount;
    size_t sem_bytes = 0;
    if (ns && (!pi_copy.pWaitSemaphores || !tt::checked_mul((size_t)ns, sizeof(VkSemaphore), &sem_bytes) ||
               !vk_can_read(pi_copy.pWaitSemaphores, sem_bytes)))
        ns = 0;
    tt::guest_array<VkSemaphore, 16> wait_sems(ns);
    tt::guest_array<VkPipelineStageFlags, 16> stages(ns);
    if (ns) {
        if (!wait_sems.p || !stages.p || !tt_peek_copy(wait_sems.p, pi_copy.pWaitSemaphores, sem_bytes)) {
            ns = 0;
        } else {
            for (uint32_t i = 0; i < ns; i++) stages.p[i] = VK_PIPELINE_STAGE_ALL_COMMANDS_BIT;
        }
    }
    uint32_t want_nf = (have_pf && pf_copy.pFences && pf_copy.swapchainCount) ? pf_copy.swapchainCount : 0;
    size_t fence_bytes = 0;
    if (want_nf && (!tt::checked_mul((size_t)want_nf, sizeof(VkFence), &fence_bytes) ||
                    !vk_can_read(pf_copy.pFences, fence_bytes)))
        want_nf = 0;
    tt::guest_array<VkFence, 16> fences(want_nf);
    uint32_t nf = 0;
    if (want_nf && fences.p && tt_peek_copy(fences.p, pf_copy.pFences, fence_bytes))
        nf = want_nf;
    PFN_vkQueueSubmit submit = __atomic_load_n(&tt_real_vkQueueSubmit, __ATOMIC_ACQUIRE);
    for (uint32_t j = 0; j < nf || (j == 0 && ns); j++) {
        VkSubmitInfo si = { VK_STRUCTURE_TYPE_SUBMIT_INFO, NULL, j ? 0 : ns, j ? NULL : wait_sems.p, j ? NULL : stages.p };
        if (submit) {
            vk_nosuspend ns_guard;
            submit(q, 1, &si, j < nf ? fences.p[j] : VK_NULL_HANDLE);
        }
    }
    size_t res_bytes = 0;
    if (write_results && pi_copy.pResults && pi_copy.swapchainCount &&
        tt::checked_mul((size_t)pi_copy.swapchainCount, sizeof(VkResult), &res_bytes) &&
        vk_can_write(pi_copy.pResults, res_bytes)) {
        for (uint32_t i = 0; i < pi_copy.swapchainCount; i++)
            if (!tt_poke_copy(&pi_copy.pResults[i], &r, sizeof r)) break;
    }
    VkSwapchainKHR first_sc = VK_NULL_HANDLE;
    if (pi_copy.swapchainCount && pi_copy.pSwapchains)
        vk_read_val(pi_copy.pSwapchains, &first_sc);
    if (r < 0 && __builtin_expect(tt_debug, 0)) {
        static unsigned n;
        extern bool tt_trace_budget_of(unsigned *n, const char *what, unsigned first);
        if (tt_trace_budget_of(&n, "vulkan lost present", 16))
            tt_log("vkQueuePresentKHR: swapchain %#llx is lost (window destroyed or present fence wait failed) -> %d\n",
                   (unsigned long long)first_sc, (int)r);
    }
    return r;
}
/* TITANIA_DEBUG: the first VK_SUBOPTIMAL_KHR and error results of presents (and acquires) on this process's windows: VK_SUBOPTIMAL_KHR
 * or VK_ERROR_OUT_OF_DATE_KHR is Mesa's WSI asking for a new swapchain, so a recreation loop shows whether it starts there */
bool tt_trace_budget(unsigned *n, const char *what);   /* process.cpp */
bool tt_trace_budget_of(unsigned *n, const char *what, unsigned first);   /* process.cpp */
/* (a counter for each result: the out-of-date results of a resize hid a lost device) */
static VKT_WINAPI __attribute__((noinline, cold)) void wsi_result_trace(const char *what, VkResult r)
{
    static unsigned n[64];
    if (tt_trace_budget_of(&n[(unsigned)r % 64], "vulkan presentation results", 16)) tt_log("vulkan: %s -> %d\n", what, (int)r);
}
static __attribute__((noinline, cold)) void wsi_timeout_trace(const char *what)
{
    static unsigned n;
    if (tt_trace_budget_of(&n, "vulkan VK_TIMEOUT", 4)) tt_log("vulkan: %s -> VK_TIMEOUT\n", what);
}
static __attribute__((noinline, cold)) void wsi_not_ready_trace(const char *what)
{
    static unsigned n;
    if (tt_trace_budget_of(&n, "vulkan VK_NOT_READY", 4)) tt_log("vulkan: %s -> VK_NOT_READY\n", what);
}
static __attribute__((noinline, cold)) void wsi_log_swapchain_images(VkSwapchainKHR s, VkResult r, bool query_only, uint32_t count)
{
    static unsigned n[64];
    if (tt_trace_budget_of(&n[(unsigned)r % 64], "vulkan vkGetSwapchainImagesKHR", 8))
        tt_log("vulkan: vkGetSwapchainImagesKHR(sc %#llx, %s) -> %d, count=%u\n",
               (unsigned long long)s, query_only ? "count" : "fetch", (int)r, count);
}
static inline VkResult wsi_result(const char *what, VkResult r)
{
    /* VK_NOT_READY / VK_TIMEOUT (polling acquires) are no recreation and would use up the slots */
    if (__builtin_expect((r < 0 || r == VK_SUBOPTIMAL_KHR) && tt_debug, 0)) wsi_result_trace(what, r);
    return r;
}
static inline VkResult wsi_wait_result(const char *what, VkResult r)
{
    if (__builtin_expect((r < 0 || r == VK_SUBOPTIMAL_KHR || r == VK_TIMEOUT) && tt_debug, 0)) wsi_result_trace(what, r);
    return r;
}
static __attribute__((noinline, cold)) void wsi_present_results_trace(const VkPresentInfoKHR *pi, VkResult r)
{
    if (r < 0 || r == VK_SUBOPTIMAL_KHR) wsi_result_trace("vkQueuePresentKHR", r);
    VkPresentInfoKHR info;
    if (vk_read_val(pi, &info) && info.pResults &&
        vk_can_read_array(info.pResults, info.swapchainCount)) {
        for (uint32_t i = 0; i < info.swapchainCount; i++) {
            VkResult ri = VK_SUCCESS;
            if (!vk_read_val(&info.pResults[i], &ri)) break;
            if ((ri < 0 || ri == VK_SUBOPTIMAL_KHR) && ri != r)
                wsi_result_trace("vkQueuePresentKHR[pResults]", ri);
        }
    }
}
static inline VkResult wsi_present_result(const VkPresentInfoKHR *pi, VkResult r)
{
    if (__builtin_expect(tt_debug, 0)) {
        VkPresentInfoKHR info;
        if (r < 0 || r == VK_SUBOPTIMAL_KHR || (vk_read_val(pi, &info) && info.pResults))
            wsi_present_results_trace(pi, r);
    }
    return r;
}
static inline VkResult wsi_acquire_result(const char *what, VkResult r)
{
    if (__builtin_expect(r != VK_SUCCESS && tt_debug, 0)) {
        if (r < 0 || r == VK_SUBOPTIMAL_KHR) wsi_result_trace(what, r);
        else if (r == VK_TIMEOUT) wsi_timeout_trace(what);
        else if (r == VK_NOT_READY) wsi_not_ready_trace(what);
    }
    return r;
}
/* VK_EXT_present_timing: map Linux CLOCK_MONOTONIC_KHR to QPC and drop CLOCK_MONOTONIC_RAW_KHR so
 * local Wayland swapchains expose QPC consistently with calibrated_timestamps() and rswap. */
static VkResult wsi_swapchain_time_domains(VkDevice dev, VkSwapchainKHR s, VkSwapchainTimeDomainPropertiesEXT *props, uint64_t *counter)
{
    if (!props) return VK_SUCCESS;
    PFN_vkGetSwapchainTimeDomainPropertiesEXT real_fn = __atomic_load_n(&tt_real_vkGetSwapchainTimeDomainPropertiesEXT, __ATOMIC_ACQUIRE);
    if (!real_fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
    VkSwapchainTimeDomainPropertiesEXT pin = {};
    if (!vk_read_val(props, &pin) || !vk_can_write(props, sizeof *props))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (counter && !vk_can_write(counter, sizeof *counter))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    const uint32_t cap = pin.timeDomainCount;
    VkTimeDomainKHR *const guest_domains = pin.pTimeDomains;
    uint64_t *const guest_ids = pin.pTimeDomainIds;
    const bool fill = guest_domains != NULL || guest_ids != NULL;
    uint64_t local_counter = 0;
    uint64_t *ctr_ptr = counter ? &local_counter : NULL;
    VkSwapchainTimeDomainPropertiesEXT host = pin;
    host.timeDomainCount = 0;
    host.pTimeDomains = NULL;
    host.pTimeDomainIds = NULL;
    VkResult r;
    { vk_nosuspend ns; r = real_fn(dev, s, &host, ctr_ptr); }
    if (r < 0) return wsi_result("vkGetSwapchainTimeDomainPropertiesEXT", r);
    if (!host.timeDomainCount) {
        uint32_t zero = 0;
        if (!tt_poke_copy(&props->timeDomainCount, &zero, sizeof zero) ||
            (counter && !tt_poke_copy(counter, &local_counter, sizeof local_counter)))
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        return wsi_result("vkGetSwapchainTimeDomainPropertiesEXT", r);
    }
    std::vector<VkTimeDomainKHR> domains;
    std::vector<uint64_t> ids;
    for (int attempt = 0; attempt < 4; attempt++) {
        if (host.timeDomainCount > domains.size()) {
            if (!tt::try_vec_grow(domains, host.timeDomainCount) ||
                !tt::try_vec_grow(ids, host.timeDomainCount))
                return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        domains.resize(host.timeDomainCount);
        ids.resize(host.timeDomainCount);
        host.pTimeDomains = domains.data();
        host.pTimeDomainIds = ids.data();
        { vk_nosuspend ns; r = real_fn(dev, s, &host, ctr_ptr); }
        if (r < 0) return wsi_result("vkGetSwapchainTimeDomainPropertiesEXT", r);
        if (r != VK_INCOMPLETE || attempt == 3) break;
        VkSwapchainTimeDomainPropertiesEXT cnt = pin;
        cnt.timeDomainCount = 0;
        cnt.pTimeDomains = NULL;
        cnt.pTimeDomainIds = NULL;
        VkResult rc;
        { vk_nosuspend ns; rc = real_fn(dev, s, &cnt, ctr_ptr); }
        if (rc < 0) return wsi_result("vkGetSwapchainTimeDomainPropertiesEXT", rc);
        if (!cnt.timeDomainCount) {
            uint32_t zero = 0;
            if (!tt_poke_copy(&props->timeDomainCount, &zero, sizeof zero) ||
                (counter && !tt_poke_copy(counter, &local_counter, sizeof local_counter)))
                return VK_ERROR_OUT_OF_HOST_MEMORY;
            return wsi_result("vkGetSwapchainTimeDomainPropertiesEXT", rc);
        }
        host.timeDomainCount = cnt.timeDomainCount;
    }
    bool host_incomplete = (r == VK_INCOMPLETE);
    uint32_t count = host.timeDomainCount < (uint32_t)domains.size() ? host.timeDomainCount : (uint32_t)domains.size();
    uint32_t kept = 0;
    bool have_qpc = false;
    bool has_mono = false;
    for (uint32_t i = 0; i < count; i++)
        if (domains[i] == VK_TIME_DOMAIN_CLOCK_MONOTONIC_KHR) { has_mono = true; break; }
    for (uint32_t i = 0; i < count; i++) {
        VkTimeDomainKHR d = domains[i];
        if (d == VK_TIME_DOMAIN_CLOCK_MONOTONIC_RAW_KHR && has_mono) continue;
        if (d == VK_TIME_DOMAIN_CLOCK_MONOTONIC_KHR ||
            (d == VK_TIME_DOMAIN_CLOCK_MONOTONIC_RAW_KHR && !has_mono)) {
            bool is_raw = (d == VK_TIME_DOMAIN_CLOCK_MONOTONIC_RAW_KHR);
            d = VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR;
            tt::SysvScopedLock l(wsi_lock);
            for (auto &c : wsi_chains)
                if (c.sc == s && c.dev == dev) {
                    bool changed = !c.has_qpc_dom || c.qpc_dom_id != ids[i] || c.qpc_dom_is_raw != is_raw;
                    c.has_qpc_dom = true; c.qpc_dom_is_raw = is_raw; c.qpc_dom_id = ids[i];
                    if (changed) __atomic_add_fetch(&wsi_chains_gen, 1, __ATOMIC_RELEASE);   /* wsi_ext_cache holds them */
                    break;
                }
        }
        if (d == VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR) {
            if (have_qpc) continue;
            have_qpc = true;
        }
        if (fill && kept < cap) {
            if (guest_domains && !tt_poke_copy(&guest_domains[kept], &d, sizeof d))
                return VK_ERROR_OUT_OF_HOST_MEMORY;
            if (guest_ids && !tt_poke_copy(&guest_ids[kept], &ids[i], sizeof ids[i]))
                return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        kept++;
    }
    uint32_t out_count = fill ? (kept < cap ? kept : cap) : kept;
    if (!tt_poke_copy(&props->timeDomainCount, &out_count, sizeof out_count) ||
        (counter && !tt_poke_copy(counter, &local_counter, sizeof local_counter)))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    return wsi_result("vkGetSwapchainTimeDomainPropertiesEXT",
                      (host_incomplete || (fill && kept > cap)) ? VK_INCOMPLETE : VK_SUCCESS);
}

/* the present of a minimized Direct3D window (wsi_unseen): its semaphores are waited for, its fences signalled, its image can be
 * acquired again */
static __attribute__((noinline, cold)) VkResult wsi_unseen_present(VkQueue q, const VkPresentInfoKHR *pi)
{
    VkSwapchainKHR sc = VK_NULL_HANDLE;
    uint32_t image = 0;
    if (!vk_read_val(pi->pSwapchains, &sc) || !vk_read_val(pi->pImageIndices, &image))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    uint64_t id = 0;
    VkPresentModeKHR mode = VK_PRESENT_MODE_MAX_ENUM_KHR;   /* (the swapchain's) */
    const VkBaseInStructure *uslow = (const VkBaseInStructure *)pi->pNext;
    const VkBaseInStructure *ufast = uslow;
    bool uadv = false;
    while (ufast) {
        VkBaseInStructure hdr;
        if (!vk_read_val(ufast, &hdr)) return VK_ERROR_OUT_OF_HOST_MEMORY;
        static_assert(sizeof(VkPresentIdKHR) == sizeof(VkPresentId2KHR) && offsetof(VkPresentIdKHR, pPresentIds) == offsetof(VkPresentId2KHR, pPresentIds));
        if (hdr.sType == VK_STRUCTURE_TYPE_PRESENT_ID_KHR || hdr.sType == VK_STRUCTURE_TYPE_PRESENT_ID_2_KHR) {
            VkPresentIdKHR p;
            if (vk_read_val((const VkPresentIdKHR *)ufast, &p) && p.swapchainCount && p.pPresentIds) vk_read_val(p.pPresentIds, &id);
        } else if (hdr.sType == VK_STRUCTURE_TYPE_SWAPCHAIN_PRESENT_MODE_INFO_KHR) {
            VkSwapchainPresentModeInfoKHR m;
            if (vk_read_val((const VkSwapchainPresentModeInfoKHR *)ufast, &m) && m.swapchainCount && m.pPresentModes) vk_read_val(m.pPresentModes, &mode);
        }
        ufast = hdr.pNext;
        if (uadv && uslow) {
            VkBaseInStructure shdr;
            if (!vk_read_val(uslow, &shdr)) return VK_ERROR_OUT_OF_HOST_MEMORY;
            uslow = shdr.pNext;
            if (ufast && ufast == uslow) return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        uadv = !uadv;
    }
    auto write_res = [&](VkResult res) {
        if (pi->pResults && pi->swapchainCount) tt_poke_copy(pi->pResults, &res, sizeof res);
        return res;
    };
    VkResult r = wsi_lost_present(q, pi, false, VK_SUCCESS, false);
    if (r == VK_SUCCESS) r = __atomic_load_n(&tt_real_vkQueueWaitIdle, __ATOMIC_ACQUIRE)(q);   /* an image is given back only when nothing uses it any more */
    if (r != VK_SUCCESS) return write_res(r);
    __atomic_store_n(&wsi_any_unseen, true, __ATOMIC_RELAXED);
    VkDevice dev = VK_NULL_HANDLE;
    {
        tt::SysvScopedLock l(wsi_lock);   /* (lock order wsi_lock -> wl.lock, as in wsi_presenting) */
        for (auto &c : wsi_chains) if (c.sc == sc) {
            dev = c.dev;
            c.unseen_id = std::max(c.unseen_id, id);
            if (mode == VK_PRESENT_MODE_MAX_ENUM_KHR) mode = c.mode;
            if (mode != VK_PRESENT_MODE_IMMEDIATE_KHR && mode != VK_PRESENT_MODE_MAILBOX_KHR)
                c.due = tt_vblank_next(vk_window_monitor(c.hwnd), std::max(tt_vblank_now(), c.due));
            break;
        }
    }
    PFN_vkReleaseSwapchainImagesKHR release = dev ? image_release_of(dev, VK_NULL_HANDLE) : NULL;
    if (!release) return write_res(VK_ERROR_SURFACE_LOST_KHR);
    VkReleaseSwapchainImagesInfoKHR ri = { VK_STRUCTURE_TYPE_RELEASE_SWAPCHAIN_IMAGES_INFO_KHR, NULL, sc, 1, &image };
    { vk_nosuspend ns; r = release(dev, &ri); }
    return write_res(r);
}

/* Cold helper for VK_EXT_present_timing translation so local_queue_present keeps a tiny stack frame without canary (H13G-12). */
[[gnu::noinline, gnu::cold]] static VkResult local_queue_present_timed(
    PFN_vkQueuePresentKHR real_fn, VkQueue q, VkPresentInfoKHR pi_copy,
    const VkPresentTimingsInfoEXT *pti_node, int pti_idx, bool *called)
{
    VkPresentTimingsInfoEXT pti_copy = {};
    if (!vk_read_val(pti_node, &pti_copy))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (!pti_copy.pTimingInfos || !pti_copy.swapchainCount)
        return VK_SUCCESS;
    if (pi_copy.swapchainCount && !pi_copy.pSwapchains)
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    uint32_t n = pti_copy.swapchainCount < pi_copy.swapchainCount ? pti_copy.swapchainCount : pi_copy.swapchainCount;
    if ((n && !vk_can_read_array(pi_copy.pSwapchains, n)) ||
        !vk_can_read_array(pti_copy.pTimingInfos, pti_copy.swapchainCount))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    tt::guest_array<VkSwapchainKHR, 8> scs(n);
    tt::guest_array<VkPresentTimingInfoEXT, 8> tinfos(pti_copy.swapchainCount);
    if ((n && (!scs.p || !scs.read(pi_copy.pSwapchains, n))) ||
        !tinfos.p || !tinfos.read(pti_copy.pTimingInfos, pti_copy.swapchainCount))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    bool need_xlate = false;
    for (uint32_t i = 0; i < n; i++) {
        /* per frame: the thread's cached chain, no lock (H9P-3) */
        if (!tinfos.p[i].targetTime || !wsi_cache_of(scs.p[i])) continue;
        if (tinfos.p[i].flags & VK_PRESENT_TIMING_INFO_PRESENT_AT_RELATIVE_TIME_BIT_EXT) {
            if (!wsi_ext_cache.saw_rel) {   /* the first one only */
                tt::SysvScopedLock l(wsi_lock);
                bool changed = false;
                for (auto &c : wsi_chains) {
                    if (c.sc == scs.p[i]) {
                        if (!c.saw_rel_target) { c.saw_rel_target = true; changed = true; }
                        break;
                    }
                }
                if (changed) __atomic_add_fetch(&wsi_chains_gen, 1, __ATOMIC_RELEASE);
                wsi_ext_cache.saw_rel = true;
            }
            continue;
        }
        if (wsi_ext_cache.has_qpc_dom && wsi_ext_cache.qpc_dom_id == tinfos.p[i].timeDomainId) {
            tinfos.p[i].targetTime = wsi_ext_cache.qpc_dom_is_raw
                ? vk_qpc_to_mono_raw_ns(tinfos.p[i].targetTime)
                : vk_qpc_to_mono_ns(tinfos.p[i].targetTime);
            need_xlate = true;
        }
    }
    if (!need_xlate) return VK_SUCCESS;
    const void *orig_next = pi_copy.pNext;
    pi_copy.pNext = NULL;
    const void **tail = &pi_copy.pNext;
    pnext_room bufs;
    pti_copy.pTimingInfos = tinfos.p;
    int k = 0;
    for (const VkBaseInStructure *x = (const VkBaseInStructure *)orig_next; x && k < pti_idx; k++) {
        VkBaseInStructure hdr;
        if (!vk_read_val(x, &hdr) || !ext_append_cloned_pnext(x, bufs, &tail))
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        x = hdr.pNext;
    }
    *tail = &pti_copy;
    *called = true;
    vk_nosuspend ns;
    return real_fn(q, &pi_copy);
}

__attribute__((no_stack_protector)) static VkResult local_queue_present(VkQueue q, const VkPresentInfoKHR *pi, const VkPresentInfoKHR *pi_probed)
{
    PFN_vkQueuePresentKHR real_fn = __atomic_load_n(&tt_real_vkQueuePresentKHR, __ATOMIC_ACQUIRE);
    const VkPresentInfoKHR &pi_copy = *pi_probed;
    wsi_present_guard present_guard;
    int mark = wsi_mark_presented(pi_copy.pSwapchains, pi_copy.swapchainCount);
    if (__builtin_expect(mark > 0, 0)) {
        present_guard.leave();
        return mark == 2 ? wsi_lost_present(q, &pi_copy) : wsi_unseen_present(q, &pi_copy);
    }
    /* Fast check: only enter cold timing helper when pNext contains VkPresentTimingsInfoEXT. */
    const VkPresentTimingsInfoEXT *pti_node = NULL;
    int pti_idx = -1, node_idx = 0;
    const VkBaseInStructure *slow = (const VkBaseInStructure *)pi_copy.pNext;
    const VkBaseInStructure *fast = slow;
    bool adv = false;
    while (fast) {
        VkBaseInStructure hdr;
        if (!vk_read_val(fast, &hdr)) return VK_ERROR_OUT_OF_HOST_MEMORY;
        if (hdr.sType == VK_STRUCTURE_TYPE_PRESENT_TIMINGS_INFO_EXT) {
            pti_node = (const VkPresentTimingsInfoEXT *)fast;
            pti_idx = node_idx;
            break;
        }
        fast = hdr.pNext;
        node_idx++;
        if (adv && slow) {
            VkBaseInStructure shdr;
            if (!vk_read_val(slow, &shdr)) return VK_ERROR_OUT_OF_HOST_MEMORY;
            slow = shdr.pNext;
            if (fast && fast == slow) return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        adv = !adv;
    }
    VkResult res = VK_SUCCESS;
    bool called = false;
    if (__builtin_expect(pti_node != NULL, 0)) {
        res = local_queue_present_timed(real_fn, q, pi_copy, pti_node, pti_idx, &called);
        if (!called && res != VK_SUCCESS) return res;
    }
    if (!called) {
        vk_nosuspend ns;
        res = real_fn(q, &pi_copy);
    }
    if (__builtin_expect(mark < 0, 0))
        wsi_notify_wl_presented(&pi_copy, res);
    if ((res == VK_SUCCESS || (pi_copy.pResults && (res == VK_SUBOPTIMAL_KHR || res == VK_ERROR_OUT_OF_DATE_KHR || res == VK_ERROR_SURFACE_LOST_KHR))) &&
        pi_copy.swapchainCount && pi_copy.pSwapchains) {
        uint32_t cnt = pi_copy.swapchainCount;
        if (vk_can_read_array(pi_copy.pSwapchains, cnt) &&
            (!pi_copy.pResults || vk_can_write_array(pi_copy.pResults, cnt))) {
            for (uint32_t i = 0; i < cnt; i++) {
                uint32_t cur = 0;
                if (pi_copy.pResults && (!tt_peek_u32(&pi_copy.pResults[i], &cur) || (VkResult)cur != VK_SUCCESS)) continue;
                VkSwapchainKHR sc_i = VK_NULL_HANDLE;
                if (!vk_read_val(&pi_copy.pSwapchains[i], &sc_i)) break;
                if (wsi_extent_suboptimal(sc_i)) {
                    if (pi_copy.pResults) tt_poke((uint32_t *)&pi_copy.pResults[i], (uint32_t)VK_SUBOPTIMAL_KHR);
                    if (res == VK_SUCCESS) res = VK_SUBOPTIMAL_KHR;
                }
            }
        }
    }
    return res;
}

/*
 * Windows lets a process present into another process's window (Chromium's GPU process renders
 * into the browser's HWND). The surface of such an HWND is a headless one here, and its
 * swapchains are Titania's own: images in exportable dmabuf memory, created with a DRM format
 * modifier both this device and the owner's compositor take, handed to the owner over a channel
 * (xwindow.cpp), which attaches them to the window's content subsurface; it gives each one back
 * when the compositor releases it. A small host swapchain on the headless surface ("shadow")
 * stands behind the handle, so swapchain commands Titania does not intercept still get a valid
 * object.
 *   acquire  waits until an image is released, then signals the semaphore/fence by importing an
 *            already-signalled sync file (VK_KHR_external_semaphore_fd / _fence_fd);
 *   present  waits for the present's semaphores on the GPU (an empty submission with a fence),
 *            then hands the image to the owner; a VK_KHR_swapchain_maintenance1 present fence is
 *            signalled the same way.
 * With explicit synchronisation (linux-drm-syncobj-v1 in the owner's compositor, sync-file export
 * and DRM syncobj timelines here) nothing waits for the GPU on the CPU:
 *   present  turns that submission's fence into a sync file and that into the frame's point on the
 *            swapchain's acquire timeline; the compositor waits for it, and a present fence gets
 *            the same sync file (it is signalled when the frame's GPU work is done, not before);
 *   acquire  takes an image whose release point the compositor has signalled (each image has its
 *            own release timeline), or that the owner sent back uncommitted.
 * The timelines are this process's DRM syncobjs; the owner only passes their fds on.
 * Supported on both x86-64 and i386 (32-bit thunks convert swapchain structs to host layout).
 */
namespace {
struct dev_rec {
    std::atomic<int> refs{1};
    std::atomic<bool> destroyed{false};
    VkDevice dev = VK_NULL_HANDLE; VkPhysicalDevice pd = VK_NULL_HANDLE; bool ok = false;
    PFN_vkGetMemoryFdKHR get_memory_fd = NULL;
    PFN_vkImportSemaphoreFdKHR import_semaphore_fd = NULL;
    PFN_vkImportFenceFdKHR import_fence_fd = NULL;
    PFN_vkGetFenceFdKHR get_fence_fd = NULL;
    PFN_vkReleaseSwapchainImagesKHR release = NULL;   /* NULL: the program did not turn on swapchain_maintenance1 */
    PFN_vkGetImageDrmFormatModifierPropertiesEXT get_modifier = NULL;
    std::vector<vk_queue_family> families;   /* the queues the program asked for (vk_gamma.cpp) */
    bool sync_fd = false;   /* a fence's payload can leave as a sync file */
};
void dev_unref(dev_rec *d)
{
    if (d && d->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) delete d;
}
struct dev_ref {
    dev_rec *p = NULL;
    dev_ref() = default;
    explicit dev_ref(dev_rec *x) : p(x) {}
    ~dev_ref() { dev_unref(p); }
    dev_ref(const dev_ref &) = delete;
    dev_ref &operator=(const dev_ref &) = delete;
    dev_ref(dev_ref &&o) noexcept : p(o.p) { o.p = NULL; }
    dev_ref &operator=(dev_ref &&o) noexcept { if (this != &o) { dev_unref(p); p = o.p; o.p = NULL; } return *this; }
    dev_rec *operator->() const { return p; }
    dev_rec *get() const { return p; }
    explicit operator bool() const { return p != NULL; }
};
/* explicit sync: `release` is the image's release timeline (a DRM syncobj handle), `point` the
 * present the owner has it for (0: not presented since it was acquired), `watched` the point the
 * swapchain's eventfd is registered for */
struct rimage { VkImage image; VkDeviceMemory mem; bool free_; uint32_t release; uint64_t point, watched; };
struct rpending {
    uint64_t present_id;
    uint64_t target_time;
    VkPresentStageFlagsEXT stage_queries;
    uint64_t time_domain_id;
    bool record_timing;
};
struct rtiming {
    uint64_t present_id;
    uint64_t target_time;
    uint64_t actual_qpc;
    VkPresentStageFlagsEXT stage;
    uint64_t time_domain_id;
    bool presented;
};
struct rswap {
    tt_io_threads users;       /* vk_lock: the threads in a call on it (rswap_ref); rswap_retire waits for them */
    bool destroying = false;   /* vk_lock */
    VkDevice dev = VK_NULL_HANDLE;
    VkSwapchainKHR shadow = VK_NULL_HANDLE; dev_ref d; int sock = -1; HWND hwnd = NULL;
    uint32_t w = 0, h = 0; VkFormat format = VK_FORMAT_UNDEFINED;
    std::vector<rimage> images;
    VkFence fence = VK_NULL_HANDLE;
    uint32_t next = 0;
    bool lost = false;
    bool suboptimal = false;   /* the owner's formats changed (XP_SUBOPTIMAL): a new swapchain would be allocated differently */
    VkPresentModeKHR mode = VK_PRESENT_MODE_FIFO_KHR;
    /* explicit sync: the acquire timeline, a syncobj to carry sync files into it, the last point */
    bool sync = false;
    uint32_t acquire = 0, carrier = 0;
    uint64_t serial = 0;
    int evfd = -1;   /* signalled with a watched release point; -1: this kernel cannot, timed waits instead */
    /* TITANIA_XP_STATS: the time spent in vkQueuePresentKHR (ns) */
    uint64_t st_n = 0, st_wall = 0, st_wall_max = 0, st_cpu = 0, st_cpu_max = 0;
    /* ... the presents that waited for the GPU on the CPU, and those whose rendering was still
     * going on when the owner got the frame */
    uint64_t st_waits = 0, st_pending = 0;
    /* what the images were allocated with: the DRM format, the modifier the driver chose, and
     * whether it refused the compositor's scan-out modifiers (so their being there is no reason for
     * a new swapchain) */
    uint32_t drm = 0; uint64_t modifier = 0; bool scanout_refused = false;
    /* present-wait & VK_EXT_present_timing state (protected by mu; never held across poll/driver calls) */
    pthread_mutex_t mu;
    pthread_cond_t cv;
    uint32_t cv_waiters = 0; /* waiters blocked on cv (protected by mu) */
    bool reading = false;   /* one thread at a time reads r->sock via tt_xp_recv(..., 0); cleared by at_end UnwindUndo on unwind */
    uint32_t alive_refs = 1; /* 1 for rswap_free ownership, +1 while drain/wait at_end UnwindUndo is armed */
    inline void wake_cv_locked() { if (cv_waiters > 0) pthread_cond_broadcast(&cv); }
    rswap *next_retired = nullptr;
    tt_io_threads polling;  /* one thread at a time sleeps in poll(r->sock, timeout) */
    uint64_t completed_present_id = 0;
    uint32_t refresh_ns = 0;
    uint32_t timing_queue_cap = 0;
    uint64_t timing_props_counter = 1;
    uint64_t time_domains_counter = 1;
    std::optional<std::deque<rpending>> pending_timings;
    std::optional<std::deque<rtiming>> past_timings;
    union { tt_xp_msg m; tt_xp_formats f; } rx_buf = {};   /* drain_nonblock receive buffer (serialized by r->reading) */
    rswap() {
        pthread_mutex_init(&mu, NULL);
        pthread_condattr_t attr;
        pthread_condattr_init(&attr);
        pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
        pthread_cond_init(&cv, &attr);
        pthread_condattr_destroy(&attr);
    }
    ~rswap() {
        pthread_cond_destroy(&cv);
        pthread_mutex_destroy(&mu);
    }
    rswap(const rswap &) = delete;
    rswap &operator=(const rswap &) = delete;
};
/* test hooks (tt_xp_test): the next image allocations fail; the first common modifier counts as the
 * only scan-out one; what the last vkCreateSwapchainKHR did */
int test_fail_images; bool test_scan_first; uint32_t test_last_create;
std::vector<dev_rec *> devs;
std::vector<rswap *> rswaps;
int nremote;   /* rswaps.size(), read without the lock on the present path */
const char *const remote_exts[] = { "VK_KHR_external_memory_fd", "VK_EXT_external_memory_dma_buf", "VK_EXT_image_drm_format_modifier",
                                    "VK_KHR_image_format_list", "VK_KHR_external_semaphore_fd", "VK_KHR_external_fence_fd" };

void rswap_free(rswap *r, VkDevice dev);
pthread_cond_t rswap_idle = PTHREAD_COND_INITIALIZER;   /* with vk_lock: the last user of a retired swapchain has left */
pid_t rswap_tid(void) { return tt_thread_has_teb() ? tt_current()->tid : 0; }   /* 0 (a thread of ours): never counts as ended */
static __attribute__((noinline)) void rswap_unref(rswap *r)
{
    tt::SysvScopedLock l(vk_lock);
    r->users.leave(rswap_tid());
    if (r->destroying && r->users.idle()) pthread_cond_broadcast(&rswap_idle);
}
/* r is in rswaps no more: ends the waits in it and returns when no call is left (bug: a count of the calls waited for good
 * for a thread that TerminateThread had ended in vkAcquireNextImageKHR or vkQueuePresentKHR) */
void rswap_retire(rswap *r)
{
    {
        tt::SysvScopedLock l(r->mu);
        r->lost = true;
        if (r->sock >= 0) shutdown(r->sock, SHUT_RDWR);   /* wakes any poll()er without closing/reusing the fd */
        r->wake_cv_locked();
    }
    tt::SysvScopedLock l(vk_lock);
    r->destroying = true;
    r->users.wait_out(&rswap_idle, &vk_lock);
}
struct rswap_ref {
    rswap *p = NULL;
    rswap_ref() = default;
    explicit rswap_ref(rswap *x) : p(x) {}
    ~rswap_ref() { if (p) rswap_unref(p); }
    rswap_ref(const rswap_ref &) = delete;
    rswap_ref &operator=(const rswap_ref &) = delete;
    rswap_ref(rswap_ref &&o) noexcept : p(o.p) { o.p = NULL; }
    rswap_ref &operator=(rswap_ref &&o) noexcept { if (this != &o) { if (p) rswap_unref(p); p = o.p; o.p = NULL; } return *this; }
    rswap *operator->() const { return p; }
    rswap *get() const { return p; }
    void reset() { if (p) { rswap_unref(p); p = NULL; } }
    explicit operator bool() const { return p != NULL; }
};
dev_ref dev_of(VkDevice d)
{
    tt::SysvScopedLock l(vk_lock);
    for (dev_rec *r : devs) {
        if (r->dev == d && !r->destroyed.load(std::memory_order_acquire)) {
            r->refs.fetch_add(1, std::memory_order_relaxed);
            return dev_ref(r);
        }
    }
    return {};
}
static __attribute__((noinline)) rswap *rswap_of_slow(VkSwapchainKHR s, VkDevice dev)
{
    tt::SysvScopedLock l(vk_lock);
    for (rswap *r : rswaps) {
        if (r->shadow == s && (!dev || !r->dev || r->dev == dev)) {
            if (!tt::try_vec_grow(r->users.tids, r->users.tids.size() + 1u)) return NULL;
            r->users.tids.push_back(rswap_tid());
            return r;
        }
    }
    return NULL;
}
inline rswap_ref rswap_of(VkSwapchainKHR s, VkDevice dev = VK_NULL_HANDLE)
{
    if (__builtin_expect(!__atomic_load_n(&nremote, __ATOMIC_ACQUIRE) || !s, 1)) return {};
    return rswap_ref(rswap_of_slow(s, dev));
}
uint32_t drm_format(VkFormat f, bool alpha)
{
#define FOURCC(a, b, c, d) ((uint32_t)(a) | ((uint32_t)(b) << 8) | ((uint32_t)(c) << 16) | ((uint32_t)(d) << 24))
    switch (f) {
    case VK_FORMAT_B8G8R8A8_UNORM: case VK_FORMAT_B8G8R8A8_SRGB: return alpha ? FOURCC('A', 'R', '2', '4') : FOURCC('X', 'R', '2', '4');
    case VK_FORMAT_R8G8B8A8_UNORM: case VK_FORMAT_R8G8B8A8_SRGB: return alpha ? FOURCC('A', 'B', '2', '4') : FOURCC('X', 'B', '2', '4');
    case VK_FORMAT_A2R10G10B10_UNORM_PACK32: return alpha ? FOURCC('A', 'R', '3', '0') : FOURCC('X', 'R', '3', '0');
    case VK_FORMAT_A2B10G10R10_UNORM_PACK32: return alpha ? FOURCC('A', 'B', '3', '0') : FOURCC('X', 'B', '3', '0');
    case VK_FORMAT_R16G16B16A16_SFLOAT: return alpha ? FOURCC('A', 'B', '4', 'H') : FOURCC('X', 'B', '4', 'H');
    default: return 0;
    }
#undef FOURCC
}
/* single-plane modifiers this device can render to in this format */
std::vector<uint64_t> device_modifiers(VkPhysicalDevice pd, VkFormat f)
{
    PFN_vkGetPhysicalDeviceFormatProperties2 fp2 = __atomic_load_n(&tt_real_vkGetPhysicalDeviceFormatProperties2, __ATOMIC_ACQUIRE);
    if (!fp2) fp2 = __atomic_load_n(&tt_real_vkGetPhysicalDeviceFormatProperties2KHR, __ATOMIC_ACQUIRE);
    if (!fp2) return {};
    VkDrmFormatModifierPropertiesListEXT ml = { VK_STRUCTURE_TYPE_DRM_FORMAT_MODIFIER_PROPERTIES_LIST_EXT };
    VkFormatProperties2 fp = { VK_STRUCTURE_TYPE_FORMAT_PROPERTIES_2, &ml };
    { vk_nosuspend ns; fp2(pd, f, &fp); }
    if (!ml.drmFormatModifierCount) return {};
    std::vector<VkDrmFormatModifierPropertiesEXT> p;
    if (!tt::try_vec_grow(p, ml.drmFormatModifierCount)) return {};
    p.resize(ml.drmFormatModifierCount);
    ml.pDrmFormatModifierProperties = p.data();
    { vk_nosuspend ns; fp2(pd, f, &fp); }
    std::vector<uint64_t> r;
    size_t n = std::min<size_t>(ml.drmFormatModifierCount, p.size());
    for (size_t i = 0; i < n; i++) {
        if (p[i].drmFormatModifierPlaneCount == 1 && (p[i].drmFormatModifierTilingFeatures & VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT)) {
            if (!tt::try_vec_grow(r, r.size() + 1u)) break;
            r.push_back(p[i].drmFormatModifier);
        }
    }
    return r;
}
/* ---- DRM syncobjs. They are kernel objects independent of the driver, so any render node that
 * has timelines will do; the handles live in this one fd. */
int sync_drm_fd = -2;   /* -2 not looked for, -1 none */
int sync_drm(void)
{
    int fd = __atomic_load_n(&sync_drm_fd, __ATOMIC_ACQUIRE);
    if (fd != -2) return fd;
    tt::SysvScopedLock l(vk_lock);
    if (sync_drm_fd != -2) return sync_drm_fd;
    fd = -1;
    for (int n = 128; n < 144 && fd < 0; n++) {
        char path[32]; snprintf(path, sizeof path, "/dev/dri/renderD%d", n);
        int f = tt_open_eintr(path, O_RDWR | O_CLOEXEC);
        if (f < 0) continue;
        struct drm_get_cap cap = { DRM_CAP_SYNCOBJ_TIMELINE, 0 };
        if (tt_drm_ioctl(f, DRM_IOCTL_GET_CAP, &cap) == 0 && cap.value) fd = f; else close(f);
    }
    if (fd < 0) TT_TRACE("remote swapchain: no DRM render node with syncobj timelines, implicit sync\n");
    __atomic_store_n(&sync_drm_fd, fd, __ATOMIC_RELEASE);
    return fd;
}
uint32_t so_create(int drm) { struct drm_syncobj_create c = {}; return tt_drm_ioctl(drm, DRM_IOCTL_SYNCOBJ_CREATE, &c) == 0 ? c.handle : 0; }
void so_destroy(int drm, uint32_t h) { if (!h || drm < 0) return; struct drm_syncobj_destroy d = { h, 0 }; tt_drm_ioctl(drm, DRM_IOCTL_SYNCOBJ_DESTROY, &d); }
int so_export(int drm, uint32_t h) { struct drm_syncobj_handle a = {}; a.handle = h; a.fd = -1; return tt_drm_ioctl(drm, DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD, &a) == 0 ? a.fd : -1; }
bool so_signal(int drm, uint32_t timeline, uint64_t point)
{
    struct drm_syncobj_timeline_array a = {}; a.handles = (uint64_t)(uintptr_t)&timeline; a.points = (uint64_t)(uintptr_t)&point; a.count_handles = 1;
    return tt_drm_ioctl(drm, DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL, &a) == 0;
}
/* `point` of `timeline` becomes the fence in `sync_file` (< 0: it is signalled now). If the kernel
 * refuses the fence, the point is signalled once the fence is: a wait, but never a point that stays
 * unsignalled (the compositor would wait for it for good). */
bool so_set_point(int drm, uint32_t carrier, uint32_t timeline, uint64_t point, int sync_file, bool *waited = NULL)
{
    if (!timeline || !point) return false;
    if (sync_file >= 0) {
        struct drm_syncobj_handle in = {}; in.handle = carrier; in.flags = DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_IMPORT_SYNC_FILE; in.fd = sync_file;
        struct drm_syncobj_transfer t = {}; t.src_handle = carrier; t.dst_handle = timeline; t.dst_point = point;
        if (carrier && tt_drm_ioctl(drm, DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE, &in) == 0 && tt_drm_ioctl(drm, DRM_IOCTL_SYNCOBJ_TRANSFER, &t) == 0) return true;
        pollfd p = { sync_file, POLLIN, 0 };
        if (waited) *waited = true;   /* a wait for the GPU on the CPU after all */
        tt_poll_eintr(&p, 1, 10000);
    }
    return so_signal(drm, timeline, point);
}
/* the first of n (handle, point) pairs that is signalled within timeout_ms, or -1 */
int so_wait(int drm, const uint32_t *handles, const uint64_t *points, uint32_t n, int timeout_ms)
{
    if (!n) return -1;
    struct drm_syncobj_timeline_wait w = {};
    w.handles = (uint64_t)(uintptr_t)handles; w.points = (uint64_t)(uintptr_t)points; w.count_handles = n;
    w.flags = DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT;   /* a point the compositor has not signalled has no fence yet */
    if (timeout_ms > 0) { timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); w.timeout_nsec = (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec + (int64_t)timeout_ms * 1000000; }
    if (tt_drm_ioctl(drm, DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT, &w) != 0 || w.first_signaled >= n) return -1;
    return (int)w.first_signaled;
}
bool so_eventfd(int drm, uint32_t handle, uint64_t point, int evfd)
{
#ifdef DRM_IOCTL_SYNCOBJ_EVENTFD
    struct drm_syncobj_eventfd e = {}; e.handle = handle; e.point = point; e.fd = evfd;
    return tt_drm_ioctl(drm, DRM_IOCTL_SYNCOBJ_EVENTFD, &e) == 0;   /* Linux 6.6 */
#else
    (void)drm; (void)handle; (void)point; (void)evfd;
    return false;
#endif
}
void sync_teardown(rswap *r)
{
    if (r->evfd >= 0) close(r->evfd);
    r->evfd = -1; r->sync = false;
    bool any = r->acquire || r->carrier;
    for (rimage &i : r->images) any = any || i.release;
    if (!any) return;   /* an implicitly synchronised swapchain: no render node is looked for just to destroy nothing */
    int drm = sync_drm();
    for (rimage &i : r->images) { so_destroy(drm, i.release); i.release = 0; }
    so_destroy(drm, r->acquire); so_destroy(drm, r->carrier);
    r->acquire = r->carrier = 0;
}
/* the timelines of a swapchain whose images the owner already has; false: implicit sync (nothing
 * was sent), or the channel broke (r->lost) */
bool sync_setup(rswap *r)
{
    int drm = sync_drm();
    if (drm < 0) return false;
    size_t need_fds = 0;
    if (!tt::checked_add(r->images.size(), (size_t)1u, &need_fds)) return false;
    std::vector<int> fds;
    if (!tt::try_vec_grow(fds, need_fds)) return false;
    bool ok = (r->acquire = so_create(drm)) && (r->carrier = so_create(drm));
    if (ok) { fds.push_back(so_export(drm, r->acquire)); ok = fds.back() >= 0; }
    for (size_t i = 0; ok && i < r->images.size(); i++) {
        ok = (r->images[i].release = so_create(drm)) != 0;
        if (ok) { fds.push_back(so_export(drm, r->images[i].release)); ok = fds.back() >= 0; }
    }
    if (ok) {
        const char *e = getenv("TITANIA_EXPLICIT_SYNC");
        r->evfd = e && !strcmp(e, "poll") ? -1 : eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        r->sync = true;
        for (size_t i = 0; i < fds.size(); i++) {
            tt_xp_msg m = {}; m.op = XP_TIMELINE; m.id = i ? (uint32_t)(i - 1) : XP_TIMELINE_ACQUIRE;
            if (!tt_xp_send(r->sock, &m, sizeof m, fds[i])) { r->lost = true; ok = false; break; }
        }
    } else TT_TRACE("remote swapchain: DRM syncobjs failed (%s), implicit sync\n", strerror(errno));
    for (int fd : fds) if (fd >= 0) close(fd);
    if (!ok) sync_teardown(r);
    return ok;
}
uint64_t clock_ns(clockid_t c) { timespec t; clock_gettime(c, &t); return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec; }
static rswap *g_rswap_retired_head = nullptr;
static void rswap_drain_retired(void);
TT_RETIRE_DRAIN_HOOK(g_rswap_drain_hook, rswap_drain_retired)
static void rswap_repush_retired(void *p)
{
    auto *list = static_cast<rswap *>(p);
    if (!list) return;
    rswap *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    rswap *head = __atomic_load_n(&g_rswap_retired_head, __ATOMIC_RELAXED);
    do { tail->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_rswap_retired_head, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_rswap_drain_hook);
}
static void rswap_drain_retired(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_rswap_retired_head, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_rswap_drain_hook);
        return;
    }
    tt::UnwindUndo repush_u(nullptr, rswap_repush_retired, /*at_end=*/true);
    rswap *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_rswap_retired_head, (rswap *)nullptr, __ATOMIC_ACQ_REL);
        repush_u.held(list);
    }
    while (list) {
        rswap *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            cur->next_retired = nullptr;
            repush_u.held(list);
        }
        delete cur;
    }
    repush_u.end();
}
static void rswap_retire_delete(rswap *r)
{
    rswap *head = __atomic_load_n(&g_rswap_retired_head, __ATOMIC_RELAXED);
    do { r->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_rswap_retired_head, &head, r, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_rswap_drain_hook);
}
void rswap_free(rswap *r, VkDevice dev)
{
    if (r->st_n)
        tt_log("xp stats (presenter, %s sync): %llu presents, vkQueuePresentKHR wall avg %.1f us (max %.1f), thread CPU avg %.1f us (max %.1f), "
               "%llu waited for the GPU on the CPU, %llu handed over while still rendering\n",
               r->sync ? "explicit" : "implicit", (unsigned long long)r->st_n, r->st_wall / 1e3 / r->st_n, r->st_wall_max / 1e3, r->st_cpu / 1e3 / r->st_n, r->st_cpu_max / 1e3,
               (unsigned long long)r->st_waits, (unsigned long long)r->st_pending);
    sync_teardown(r);
    if (r->sock >= 0) { close(r->sock); r->sock = -1; }   /* the owner drops the buffers */
    if (!r->d || !r->d->destroyed.load(std::memory_order_acquire)) {
        vk_nosuspend ns;
        auto destroy_img = __atomic_load_n(&tt_real_vkDestroyImage, __ATOMIC_ACQUIRE);
        auto free_mem = __atomic_load_n(&tt_real_vkFreeMemory, __ATOMIC_ACQUIRE);
        for (rimage &i : r->images) { if (i.image) destroy_img(dev, i.image, NULL); if (i.mem) free_mem(dev, i.mem, NULL); }
        if (r->fence) __atomic_load_n(&tt_real_vkDestroyFence, __ATOMIC_ACQUIRE)(dev, r->fence, NULL);
    }
    r->d = dev_ref{};
    r->images.clear();
    if (__atomic_sub_fetch(&r->alive_refs, 1u, __ATOMIC_ACQ_REL) == 0u)
        delete r;
    rswap_drain_retired();
}
bool make_images(rswap *r, VkDevice dev, const VkSwapchainCreateInfoKHR *ci, const uint64_t *mods, size_t nmods, uint32_t drm, uint32_t count)
{
    VkPhysicalDeviceMemoryProperties mp;
    { vk_nosuspend ns; __atomic_load_n(&tt_real_vkGetPhysicalDeviceMemoryProperties, __ATOMIC_ACQUIRE)(r->d->pd, &mp); }
    VkImageFormatListCreateInfo fl_snap = {};
    bool have_fl = false;
    for (const VkBaseInStructure *s = (const VkBaseInStructure *)ci->pNext; s;) {
        VkBaseInStructure hdr;
        if (!vk_read_val(s, &hdr)) return false;
        if (hdr.sType == VK_STRUCTURE_TYPE_IMAGE_FORMAT_LIST_CREATE_INFO &&
            vk_read_val((const VkImageFormatListCreateInfo *)s, &fl_snap))
            have_fl = true;
        s = hdr.pNext;
    }
    for (uint32_t n = 0; n < count; n++) {
        VkImageFormatListCreateInfo flc = have_fl ? fl_snap : VkImageFormatListCreateInfo{};
        flc.pNext = NULL;
        VkImageDrmFormatModifierListCreateInfoEXT ml = { VK_STRUCTURE_TYPE_IMAGE_DRM_FORMAT_MODIFIER_LIST_CREATE_INFO_EXT, have_fl ? &flc : NULL, (uint32_t)nmods, mods };
        VkExternalMemoryImageCreateInfo ext = { VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO, &ml, VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT };
        VkImageCreateInfo ic = { VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO, &ext };
        if (ci->flags & VK_SWAPCHAIN_CREATE_MUTABLE_FORMAT_BIT_KHR) ic.flags |= VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT;
        ic.imageType = VK_IMAGE_TYPE_2D; ic.format = ci->imageFormat; ic.extent = { r->w, r->h, 1 };
        ic.mipLevels = 1; ic.arrayLayers = ci->imageArrayLayers ? ci->imageArrayLayers : 1; ic.samples = VK_SAMPLE_COUNT_1_BIT;
        ic.tiling = VK_IMAGE_TILING_DRM_FORMAT_MODIFIER_EXT; ic.usage = ci->imageUsage;
        ic.sharingMode = ci->imageSharingMode; ic.queueFamilyIndexCount = ci->queueFamilyIndexCount; ic.pQueueFamilyIndices = ci->pQueueFamilyIndices;
        ic.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
        rimage im = { VK_NULL_HANDLE, VK_NULL_HANDLE, true, 0, 0, 0 };
        int fd = -1;
        VkImageDrmFormatModifierPropertiesEXT mprop = { VK_STRUCTURE_TYPE_IMAGE_DRM_FORMAT_MODIFIER_PROPERTIES_EXT };
        VkSubresourceLayout lay = {};
        {
            vk_nosuspend ns;
            VkResult res = __atomic_load_n(&tt_real_vkCreateImage, __ATOMIC_ACQUIRE)(dev, &ic, NULL, &im.image);
            if (res != VK_SUCCESS) { TT_TRACE("remote swapchain: vkCreateImage(format %d, %zu modifiers) -> %d\n", ci->imageFormat, nmods, res); return false; }
            if (!tt::try_vec_grow(r->images, r->images.size() + 1)) {
                __atomic_load_n(&tt_real_vkDestroyImage, __ATOMIC_ACQUIRE)(dev, im.image, NULL);
                return false;
            }
            r->images.push_back(im);
            rimage &i = r->images.back();
            if (n == 1 && test_fail_images > 0) { test_fail_images--; return false; }   /* test hook: with one image already at the owner */
            VkMemoryRequirements req; __atomic_load_n(&tt_real_vkGetImageMemoryRequirements, __ATOMIC_ACQUIRE)(dev, i.image, &req);
            uint32_t type = UINT32_MAX;
            for (uint32_t t = 0; t < mp.memoryTypeCount && type == UINT32_MAX; t++) if ((req.memoryTypeBits & (1u << t)) && (mp.memoryTypes[t].propertyFlags & VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT)) type = t;
            for (uint32_t t = 0; t < mp.memoryTypeCount && type == UINT32_MAX; t++) if (req.memoryTypeBits & (1u << t)) type = t;
            VkMemoryDedicatedAllocateInfo ded = { VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO, NULL, i.image, VK_NULL_HANDLE };
            VkExportMemoryAllocateInfo exp = { VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, &ded, VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT };
            VkMemoryAllocateInfo ai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &exp, req.size, type };
            if (type == UINT32_MAX || __atomic_load_n(&tt_real_vkAllocateMemory, __ATOMIC_ACQUIRE)(dev, &ai, NULL, &i.mem) != VK_SUCCESS || __atomic_load_n(&tt_real_vkBindImageMemory, __ATOMIC_ACQUIRE)(dev, i.image, i.mem, 0) != VK_SUCCESS) return false;
            VkMemoryGetFdInfoKHR gi = { VK_STRUCTURE_TYPE_MEMORY_GET_FD_INFO_KHR, NULL, i.mem, VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT };
            if (r->d->get_memory_fd(dev, &gi, &fd) != VK_SUCCESS) return false;
            r->d->get_modifier(dev, i.image, &mprop);
            VkImageSubresource sub = { VK_IMAGE_ASPECT_MEMORY_PLANE_0_BIT_EXT, 0, 0 };
            __atomic_load_n(&tt_real_vkGetImageSubresourceLayout, __ATOMIC_ACQUIRE)(dev, i.image, &sub, &lay);
        }
        tt_xp_msg m = {}; m.op = XP_BUFFER; m.id = n; m.w = r->w; m.h = r->h; m.format = drm;
        m.offset = (uint32_t)lay.offset; m.stride = (uint32_t)lay.rowPitch; m.modifier = mprop.drmFormatModifier;
        bool sent = tt_xp_send(r->sock, &m, sizeof m, fd);
        close(fd);
        if (!sent) { r->lost = true; return false; }
        r->modifier = m.modifier;
        if (n == 0) TT_TRACE("remote swapchain %ux%u: dmabuf format %.4s modifier %#llx stride %u\n", r->w, r->h, (const char *)&drm, (unsigned long long)m.modifier, m.stride);
    }
    return true;
}
/* RELEASE messages from the owner; timeout_ms < 0: block; false when the channel is gone */
/* The owner's compositor has another list of formats for the window now (XP_FORMATS again). As
 * Mesa's WSI does, the swapchain is only suboptimal if a new one would really be allocated better:
 * see tt_xp_suboptimal. A list that merely changed (order, tranches added or removed around the
 * modifier in use, leaving fullscreen) is none of the application's business; reporting every
 * change cost a swapchain recreation each time, and went back and forth with a compositor that
 * drops its scan-out tranche again. */
void formats_changed(rswap *r, tt_xp_formats *f, size_t n)
{
    size_t have = (n - offsetof(tt_xp_formats, f)) / sizeof f->f[0];
    if (f->count > have) f->count = (uint32_t)have;
    bool sub = false;
    { tt::SysvScopedLock l(r->mu); sub = r->suboptimal; }
    if (!r->d || r->d->destroyed.load(std::memory_order_acquire) || sub) return;
    std::vector<uint64_t> ours = device_modifiers(r->d->pd, r->format);
    if (!tt_xp_suboptimal(f, r->drm, ours.data(), (uint32_t)ours.size(), r->modifier, r->scanout_refused)) return;
    { tt::SysvScopedLock l(r->mu); r->suboptimal = true; }
    TT_TRACE("remote swapchain: the compositor's formats changed and modifier %#llx is not what a new swapchain would get: suboptimal\n", (unsigned long long)r->modifier);
}
uint64_t mono_to_qpc(uint64_t mono_ns)
{
    int64_t total = (int64_t)mono_ns + tt_suspend_bias_ns();
    return total > 0 ? (uint64_t)total / 100 : 0;
}
timespec mono_deadline(uint64_t add_ns)
{
    timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t nsec = (uint64_t)ts.tv_nsec + (add_ns % 1000000000ull);
    ts.tv_sec += (time_t)(add_ns / 1000000000ull + nsec / 1000000000ull);
    ts.tv_nsec = (long)(nsec % 1000000000ull);
    return ts;
}
static void rswap_cv_wait_undo(void *p)
{
    auto *r = static_cast<rswap *>(p);
    if (!r) return;
    {
        tt::PlainLock l(r->mu);
        if (r->cv_waiters) r->cv_waiters--;
    }
    if (__atomic_sub_fetch(&r->alive_refs, 1u, __ATOMIC_ACQ_REL) == 0u)
        rswap_retire_delete(r);
}
static void rswap_reading_undo(void *p)
{
    auto *r = static_cast<rswap *>(p);
    if (!r) return;
    {
        tt::PlainLock l(r->mu);
        r->reading = false;
        r->wake_cv_locked();
    }
    if (__atomic_sub_fetch(&r->alive_refs, 1u, __ATOMIC_ACQ_REL) == 0u)
        rswap_retire_delete(r);
}
/* Non-blocking drain of every datagram queued on r->sock. Serialised via r->reading so two
 * threads (acquire + vkWaitForPresentKHR) never race tt_xp_recv on the same socket. */
bool drain_nonblock(rswap *r, bool *got_any = NULL)
{
    if (got_any) *got_any = false;
    tt::UnwindUndo wait_undo(nullptr, rswap_cv_wait_undo, /*at_end=*/true);
    tt::UnwindUndo read_undo(nullptr, rswap_reading_undo, /*at_end=*/true);
    {
        tt::SysvScopedLock l(r->mu);
        if (r->reading && !tt_process_only_exiter()) {
            r->cv_waiters++;
            __atomic_add_fetch(&r->alive_refs, 1u, __ATOMIC_RELAXED);
            wait_undo.held(r);
            while (r->reading && !tt_process_only_exiter())
                tt_cond_wait_look(&r->cv, &r->mu);
            r->cv_waiters--;
            wait_undo.end();
            (void)__atomic_sub_fetch(&r->alive_refs, 1u, __ATOMIC_ACQ_REL);
        }
        if (r->lost || r->reading) return false;
        r->reading = true;
        __atomic_add_fetch(&r->alive_refs, 1u, __ATOMIC_RELAXED);
        read_undo.held(r);
    }
    bool lost = false;
    for (;;) {
        auto &u = r->rx_buf;   /* a datagram is one or the other; both start with op */
        tt_xp_msg &m = u.m; int fd;
        ssize_t n = tt_xp_recv(r->sock, &u, sizeof u, &fd, 0);
        if (fd >= 0) close(fd);
        if (n == 0) break;
        if (n < 0) { lost = true; break; }
        if (got_any) *got_any = true;
        if (n >= (ssize_t)offsetof(tt_xp_formats, f) && u.f.op == XP_FORMATS) { formats_changed(r, &u.f, (size_t)n); continue; }
        if (n != (ssize_t)sizeof m) continue;
        if (m.op == XP_SUBOPTIMAL) {
            tt::SysvScopedLock l(r->mu);
            r->suboptimal = true;
        } else if (m.op == XP_RELEASE) {
            uint32_t sig_tl = 0; uint64_t sig_pt = 0;
            {
                tt::SysvScopedLock l(r->mu);
                if (m.id < r->images.size()) {
                    rimage &i = r->images[m.id];
                    /* explicit sync: only the present it names (a late answer for an earlier present of the
                     * image must not free the one the compositor has now) */
                    if (!r->sync) i.free_ = true;
                    else if (m.point && m.point == i.point) {
                        /* The frame was never committed, so the compositor will not signal this point. If it
                         * is registered with the eventfd, we signal it on our own timeline: the registration
                         * goes away with it instead of staying until the image is next shown (ten a second
                         * piled up while the window was hidden or blocked). The compositor's later points
                         * are higher, the timeline stays monotonic. */
                        if (i.watched == m.point && i.release) { sig_tl = i.release; sig_pt = m.point; }
                        i.free_ = true; i.point = 0;
                    }
                }
            }
            if (sig_tl) so_signal(sync_drm(), sig_tl, sig_pt);
        } else if (m.op == XP_PRESENTED) {
            tt::SysvScopedLock l(r->mu);
            if (m.w >= 500000u && m.w <= 1000000000u && r->refresh_ns != m.w) {
                r->refresh_ns = m.w;
                r->timing_props_counter++;
            }
            uint64_t pid = m.modifier;
            if (pid && pid > r->completed_present_id) r->completed_present_id = pid;
            bool matched = false;
            rpending pend = {};
            if (r->pending_timings) {
                if (pid != 0) {
                    for (auto it = r->pending_timings->begin(); it != r->pending_timings->end(); ++it) {
                        if (it->present_id == pid) { pend = *it; r->pending_timings->erase(it); matched = true; break; }
                    }
                } else {
                    for (auto it = r->pending_timings->begin(); it != r->pending_timings->end(); ++it) {
                        if (it->present_id == 0) { pend = *it; r->pending_timings->erase(it); matched = true; break; }
                    }
                }
            }
            if (r->timing_queue_cap > 0 && (!matched || pend.record_timing)) {
                bool presented = (m.flags & 1u) != 0 && m.point != 0;
                rtiming t = {};
                t.present_id = pid;
                t.target_time = matched ? pend.target_time : 0;
                t.actual_qpc = presented ? mono_to_qpc(m.point) : 0;
                t.stage = VK_PRESENT_STAGE_IMAGE_FIRST_PIXEL_OUT_BIT_EXT;
                if (matched && pend.stage_queries &&
                    !(pend.stage_queries & VK_PRESENT_STAGE_IMAGE_FIRST_PIXEL_OUT_BIT_EXT) &&
                    (pend.stage_queries & VK_PRESENT_STAGE_IMAGE_FIRST_PIXEL_VISIBLE_BIT_EXT))
                    t.stage = VK_PRESENT_STAGE_IMAGE_FIRST_PIXEL_VISIBLE_BIT_EXT;
                t.time_domain_id = (matched && pend.time_domain_id) ? pend.time_domain_id : 1;
                t.presented = presented;
                if (r->past_timings)
                    while (r->past_timings->size() >= r->timing_queue_cap) r->past_timings->pop_front();
                if (vk_try_opt_deque_init(r->past_timings) && tt::try_deque_push_ok(*r->past_timings)) r->past_timings->push_back(t);
            }
        }
    }
    bool retire_self = false;
    bool ok;
    {
        tt::SysvScopedLock l(r->mu);
        if (lost) r->lost = true;
        r->reading = false;
        read_undo.end();
        r->wake_cv_locked();
        ok = !r->lost;
        retire_self = (__atomic_sub_fetch(&r->alive_refs, 1u, __ATOMIC_ACQ_REL) == 0u);
    }
    if (retire_self) delete r;
    return ok;
}
bool drain(rswap *r, int timeout_ms, bool stop_if_free = false)
{
    bool got = false;
    if (!drain_nonblock(r, &got)) return false;
    if (got || timeout_ms == 0) return true;
    bool do_poll = false;
    tt::UnwindUndo wait_undo(nullptr, rswap_cv_wait_undo, /*at_end=*/true);
    {
        tt::SysvScopedLock l(r->mu);
        if (r->lost) return false;
        if (stop_if_free) {
            for (const rimage &i : r->images) if (i.free_) return true;
        }
        r->polling.drop_ended([](pid_t) {});
        if (!r->polling.idle() || r->reading || !tt::try_vec_grow(r->polling.tids, r->polling.tids.size() + 1u)) {
            r->cv_waiters++;
            __atomic_add_fetch(&r->alive_refs, 1u, __ATOMIC_RELAXED);
            wait_undo.held(r);
            tt_cond_wait_look(&r->cv, &r->mu, timeout_ms < 0 ? -1 : (int64_t)clock_ns(CLOCK_MONOTONIC) + timeout_ms * 1000000ll);
            r->cv_waiters--;
            wait_undo.end();
            (void)__atomic_sub_fetch(&r->alive_refs, 1u, __ATOMIC_ACQ_REL);
        } else {
            r->polling.tids.push_back(rswap_tid());
            do_poll = true;
        }
    }
    if (do_poll) {
        pollfd p = { r->sock, POLLIN, 0 };
        tt_poll_eintr(&p, 1, timeout_ms);
        bool ok = drain_nonblock(r);
        tt::SysvScopedLock l(r->mu);
        r->polling.leave(rswap_tid());
        r->wake_cv_locked();
        return ok && !r->lost;
    }
    return drain_nonblock(r);
}
/* explicit sync: the images whose release point the compositor has signalled are free again */
void sync_collect(rswap *r)
{
    int drm = sync_drm();
    std::vector<uint32_t> vh, vw;
    std::vector<uint64_t> vp;
    for (;;) {
        uint32_t handles[64]; uint64_t points[64]; uint32_t which[64], n = 0;
        uint32_t *hp = handles, *wp = which;
        uint64_t *pp = points;
        {
            tt::SysvScopedLock l(r->mu);
            uint32_t busy = 0;
            for (const rimage &img : r->images) if (!img.free_ && img.point) busy++;
            if (busy > 64u && tt::try_vec_grow(vh, busy) && tt::try_vec_grow(vp, busy) && tt::try_vec_grow(vw, busy)) {
                vh.resize(busy); vp.resize(busy); vw.resize(busy);
                hp = vh.data(); pp = vp.data(); wp = vw.data();
                for (uint32_t i = 0; i < r->images.size(); i++)
                    if (!r->images[i].free_ && r->images[i].point) { hp[n] = r->images[i].release; pp[n] = r->images[i].point; wp[n++] = i; }
            } else {
                for (uint32_t i = 0; i < r->images.size() && n < 64u; i++)
                    if (!r->images[i].free_ && r->images[i].point) { handles[n] = r->images[i].release; points[n] = r->images[i].point; which[n++] = i; }
            }
        }
        int k = so_wait(drm, hp, pp, n, 0);
        if (k < 0) return;
        tt::SysvScopedLock l(r->mu);
        if (wp[k] < r->images.size() && r->images[wp[k]].point == pp[k]) {
            r->images[wp[k]].free_ = true; r->images[wp[k]].point = 0;
        }
    }
}
/* explicit sync: until a presented image's release point is signalled, the owner says something, or
 * timeout_ms pass; false when the channel is gone */
bool sync_wait(rswap *r, int timeout_ms)
{
    /* what the owner already sent back first: no eventfd registration for points it bounced (they
     * are never signalled, and each registration lives as long as the syncobj) */
    if (!drain_nonblock(r)) return false;
    int drm = sync_drm();
    uint32_t handles[64]; uint64_t points[64]; uint32_t n = 0;
    std::vector<uint32_t> vh; std::vector<uint64_t> vp;
    uint32_t *hp = handles; uint64_t *pp = points;
    int evfd = -1;
    {
        tt::SysvScopedLock l(r->mu);
        uint32_t busy = 0;
        for (rimage &i : r->images) {
            if (i.free_) return true;
            if (i.point) busy++;
        }
        uint32_t cap = 64u;
        if (busy > 64u && tt::try_vec_grow(vh, busy) && tt::try_vec_grow(vp, busy)) {
            vh.resize(busy); vp.resize(busy);
            hp = vh.data(); pp = vp.data(); cap = busy;
        }
        for (rimage &i : r->images) {
            if (i.free_ || !i.point) continue;
            if (n < cap) { hp[n] = i.release; pp[n++] = i.point; }
            if (r->evfd >= 0 && i.watched != i.point) {
                if (so_eventfd(drm, i.release, i.point, r->evfd)) i.watched = i.point;
                else { close(r->evfd); r->evfd = -1; }   /* before Linux 6.6 */
            }
        }
        evfd = r->evfd;
    }
    if (!n) return drain(r, timeout_ms, true);   /* every image is with the application or the owner's queue */
    if (evfd >= 0) {
        pollfd p[2] = { { r->sock, POLLIN, 0 }, { evfd, POLLIN, 0 } };
        int k = tt_poll_eintr(p, 2, timeout_ms);
        if (k > 0 && p[1].revents) {
            uint64_t v;
            ssize_t rr;
            do { rr = read(evfd, &v, sizeof v); } while (rr < 0 && errno == EINTR);
        }
    } else so_wait(drm, hp, pp, n, timeout_ms < 0 || timeout_ms > 2 ? 2 : timeout_ms);   /* short, so the owner is heard too */
    return drain_nonblock(r);
}
}

static void rswap_rollback_poke_fail(rswap *r, VkDevice dev, VkSwapchainKHR shadow)
{
    bool removed = false;
    {
        tt::SysvScopedLock l(vk_lock);
        for (size_t i = 0; i < rswaps.size(); i++) {
            if (rswaps[i] == r) { rswaps[i] = rswaps.back(); rswaps.pop_back(); __atomic_store_n(&nremote, (int)rswaps.size(), __ATOMIC_RELEASE); removed = true; break; }
        }
    }
    if (!removed) return;
    rswap_retire(r);
    if (shadow && (!r->d || !r->d->destroyed.load(std::memory_order_acquire))) {
        if (auto fn = __atomic_load_n(&tt_real_vkDestroySwapchainKHR, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; fn(dev, shadow, NULL); }
    }
    rswap_free(r, dev);
}
static VKT_WINAPI VkResult tt_vk_special_vkCreateSwapchainKHR(VkDevice dev, const VkSwapchainCreateInfoKHR *ci, const VkAllocationCallbacks *a, VkSwapchainKHR *out)
{
    (void)a;
    VkSwapchainCreateInfoKHR ci_snap;
    if (!ci || !out || !tt_peek_copy(&ci_snap, ci, sizeof ci_snap)) return VK_ERROR_INITIALIZATION_FAILED;
    if (!vk_can_write(out, sizeof *out)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    ci = &ci_snap;
    if (ci->imageSharingMode == VK_SHARING_MODE_CONCURRENT &&
        !vk_can_read_array(ci->pQueueFamilyIndices, ci->queueFamilyIndexCount))
        return VK_ERROR_INITIALIZATION_FAILED;
    if (ci->pNext) {
        if (!vk_pnext_readable(ci->pNext)) return VK_ERROR_OUT_OF_HOST_MEMORY;
        for (const VkBaseInStructure *s = (const VkBaseInStructure *)ci->pNext; s;) {
            VkBaseInStructure hdr;
            if (!vk_read_val(s, &hdr)) return VK_ERROR_OUT_OF_HOST_MEMORY;
            if (hdr.sType == VK_STRUCTURE_TYPE_IMAGE_FORMAT_LIST_CREATE_INFO) {
                VkImageFormatListCreateInfo fl;
                if (!vk_read_val((const VkImageFormatListCreateInfo *)s, &fl) ||
                    !vk_can_read_array(fl.pViewFormats, fl.viewFormatCount))
                    return VK_ERROR_OUT_OF_HOST_MEMORY;
            } else if (hdr.sType == VK_STRUCTURE_TYPE_SWAPCHAIN_PRESENT_MODES_CREATE_INFO_KHR) {
                VkSwapchainPresentModesCreateInfoKHR pm;
                if (!vk_read_val((const VkSwapchainPresentModesCreateInfoKHR *)s, &pm) ||
                    !vk_can_read_array(pm.pPresentModes, pm.presentModeCount))
                    return VK_ERROR_OUT_OF_HOST_MEMORY;
            }
            s = hdr.pNext;
        }
    }
    const bool dcomp_blend = surface_blends(ci->surface);
    bool blend = dcomp_blend;
    bool blt = false;
    if (!blend) {
        HWND h = surface_hwnd(ci->surface);
        if (h && hwnd_is_blt(h)) {
            blt = true;
            tt_window *w = tt_window_get(h);
            if (w && tt_window_glass(w) != 0) blend = true;
        }
    }
    if (!surface_is_remote(ci->surface)) {
        const void *caller = __builtin_return_address(0);
        if (blend) {   /* (the driver's own list: ours says opaque only) */
            VkSurfaceCapabilitiesKHR caps = {};
            dev_ref d = dev_of(dev);
            VkResult cr = VK_ERROR_INITIALIZATION_FAILED;
            if (d) { vk_nosuspend ns; cr = __atomic_load_n(&tt_real_vkGetPhysicalDeviceSurfaceCapabilitiesKHR, __ATOMIC_ACQUIRE)(d->pd, ci->surface, &caps); }
            blend = cr == VK_SUCCESS && (caps.supportedCompositeAlpha & VK_COMPOSITE_ALPHA_PRE_MULTIPLIED_BIT_KHR);
        }
        VkSwapchainKHR old_shadow = VK_NULL_HANDLE;
        if (rswap_ref old = rswap_of(ci->oldSwapchain, dev)) old_shadow = old->shadow;
        if (old_shadow) { VkSwapchainCreateInfoKHR c = *ci; c.oldSwapchain = old_shadow; return wsi_create_swapchain(dev, &c, out, caller, blend, blt, dcomp_blend); }
        return wsi_create_swapchain(dev, ci, out, caller, blend, blt, dcomp_blend);
    }
    dev_ref d = dev_of(dev);
    if (!d || !d->ok) { tt_log("vulkan: presenting into another process's window needs dmabuf export and sync-fd import (missing on this device)\n"); return VK_ERROR_INITIALIZATION_FAILED; }
    HWND hwnd = surface_hwnd(ci->surface);
    uint32_t drm = drm_format(ci->imageFormat, blend || ci->compositeAlpha != VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR);
    if (!drm) { TT_TRACE("remote swapchain: format %d has no dmabuf equivalent\n", ci->imageFormat); return VK_ERROR_FORMAT_NOT_SUPPORTED; }
    tt_xwin_info info;
    int sock = tt_xwin_channel(hwnd, &info);
    if (sock < 0) return VK_ERROR_SURFACE_LOST_KHR;
    rswap *r = new (std::nothrow) rswap();
    if (!r) { close(sock); return VK_ERROR_OUT_OF_HOST_MEMORY; }
    r->dev = dev; r->d = std::move(d); r->sock = sock; r->hwnd = hwnd;
    r->w = ci->imageExtent.width ? ci->imageExtent.width : 1u;
    r->h = ci->imageExtent.height ? ci->imageExtent.height : 1u;
    r->format = ci->imageFormat;
    r->mode = ci->presentMode;
    /* the owner's compositor formats come first (per-call buffer so concurrent swapchains never stall on a static lock) */
    std::vector<uint64_t> ours = device_modifiers(r->d->pd, ci->imageFormat), mods;
    if (!ours.empty()) {
        if (!tt::try_vec_grow(mods, ours.size())) { rswap_free(r, dev); return VK_ERROR_OUT_OF_HOST_MEMORY; }
        mods.resize(ours.size());
    }
    bool owner_sync; uint32_t nscan = 0;
    r->drm = drm;
    {
        tt_xp_formats *f = (tt_xp_formats *)calloc(1, sizeof *f);
        if (!f) { rswap_free(r, dev); return VK_ERROR_OUT_OF_HOST_MEMORY; }
        int fd;
        ssize_t n = tt_xp_recv(sock, f, sizeof *f, &fd, 5000);
        if (fd >= 0) close(fd);
        if (n < (ssize_t)offsetof(tt_xp_formats, f) || f->op != XP_FORMATS) { free(f); rswap_free(r, dev); return VK_ERROR_SURFACE_LOST_KHR; }
        if (f->count > (n - offsetof(tt_xp_formats, f)) / sizeof f->f[0]) f->count = (uint32_t)((n - offsetof(tt_xp_formats, f)) / sizeof f->f[0]);
        mods.resize(tt_xp_pick_modifiers(f, drm, ours.data(), (uint32_t)ours.size(), mods.data(), &nscan));
        if (mods.empty() && blend) {   /* a compositor without this format's alpha: opaque is better than nothing */
            r->drm = drm = drm_format(ci->imageFormat, false);
            mods.resize(ours.size());
            mods.resize(tt_xp_pick_modifiers(f, drm, ours.data(), (uint32_t)ours.size(), mods.data(), &nscan));
        }
        owner_sync = (f->flags & XPF_SYNCOBJ) != 0;
        free(f);
    }
    if (mods.empty()) { tt_log("vulkan: no dmabuf modifier for format %d that both the GPU and the compositor take\n", ci->imageFormat); rswap_free(r, dev); return VK_ERROR_FORMAT_NOT_SUPPORTED; }
    if (test_scan_first && !nscan && mods.size() > 1) nscan = 1;   /* test hook */
    if (nscan) TT_TRACE("remote swapchain: %u of %zu modifiers are in the compositor's scan-out tranche (fullscreen window)\n", nscan, mods.size());
    uint32_t count = ci->minImageCount < 3 ? 3 : ci->minImageCount;
    /* The scan-out modifiers alone first (the compositor can then put the images on a plane); if the
     * driver refuses them (usage, extent, memory), every modifier both sides take, as for a window
     * that is not fullscreen; then linear. Offering the scan-out ones only made a swapchain that
     * worked windowed fail with VK_ERROR_OUT_OF_DEVICE_MEMORY once its window was fullscreen. */
    struct ModSlice { const uint64_t *p; size_t n; };
    static constexpr uint64_t linear_mod = 0;
    ModSlice tries[3];
    size_t ntries = 0;
    bool scan_try = nscan && nscan < mods.size();
    if (scan_try) tries[ntries++] = { mods.data(), nscan };
    tries[ntries++] = { mods.data(), mods.size() };
    if ((mods.size() > 1 || mods[0] != 0) && std::find(mods.begin(), mods.end(), (uint64_t)0) != mods.end())
        tries[ntries++] = { &linear_mod, 1 };
    bool ok = false, full = false; uint32_t attempts = 0;
    for (size_t t = 0; t < ntries && !ok && !r->lost; t++) {
        if (t) {   /* what the attempt before left: here and at the owner */
            size_t prev_n = r->images.size();
            {
                vk_nosuspend ns;
                auto destroy_img = __atomic_load_n(&tt_real_vkDestroyImage, __ATOMIC_ACQUIRE);
                auto free_mem = __atomic_load_n(&tt_real_vkFreeMemory, __ATOMIC_ACQUIRE);
                for (rimage &i : r->images) { if (i.image) destroy_img(dev, i.image, NULL); if (i.mem) free_mem(dev, i.mem, NULL); }
            }
            r->images.clear();
            tt_xp_msg m = {}; m.op = XP_FREE;
            for (size_t i = 0; i < prev_n; i++) { m.id = (uint32_t)i; tt_xp_send(sock, &m, sizeof m, -1); }
        }
        attempts++;
        ok = make_images(r, dev, ci, tries[t].p, tries[t].n, drm, count);
        full = ok && tries[t].n == mods.size();
    }
    r->scanout_refused = ok && scan_try && attempts > 1;
    test_last_create = attempts | ((uint32_t)(mods.size() > 255 ? 255 : mods.size()) << 8) | ((nscan > 255 ? 255 : nscan) << 16) | (r->scanout_refused ? 1u << 24 : 0) | (ok ? 1u << 25 : 0) | (full ? 1u << 26 : 0);
    if (attempts > 1) TT_TRACE("remote swapchain: images after %u attempts (%s)\n", attempts, !ok ? "none worked" : r->scanout_refused ? "not with the scan-out modifiers" : "linear");
    /* explicit sync when the owner's compositor and this device can; its fence leaves as a sync file */
    if (ok && owner_sync && r->d->sync_fd && tt_xp_explicit_sync()) sync_setup(r);
    VkExportFenceCreateInfo fe = { VK_STRUCTURE_TYPE_EXPORT_FENCE_CREATE_INFO, NULL, VK_EXTERNAL_FENCE_HANDLE_TYPE_SYNC_FD_BIT };
    VkFenceCreateInfo fc = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, r->sync ? &fe : NULL };
    if (ok && !r->lost) { vk_nosuspend ns; ok = __atomic_load_n(&tt_real_vkCreateFence, __ATOMIC_ACQUIRE)(dev, &fc, NULL, &r->fence) == VK_SUCCESS; }
    else ok = false;
    /* the shadow: a minimal host swapchain on the headless surface */
    VkSwapchainCreateInfoKHR sc = *ci;
    sc.imageExtent = { 1, 1 };
    if (rswap_ref old = rswap_of(ci->oldSwapchain, dev)) sc.oldSwapchain = old->shadow;
    if (ok) { vk_nosuspend ns; ok = __atomic_load_n(&tt_real_vkCreateSwapchainKHR, __ATOMIC_ACQUIRE)(dev, &sc, NULL, &r->shadow) == VK_SUCCESS; }
    if (!ok) { bool gone = r->lost; rswap_free(r, dev); return gone ? VK_ERROR_SURFACE_LOST_KHR : VK_ERROR_OUT_OF_DEVICE_MEMORY; }   /* the owner went away meanwhile, or no images */
    VkSwapchainKHR shadow = r->shadow;
    bool pushed = false;
    {
        tt::SysvScopedLock l(vk_lock);
        if (tt::try_vec_grow(rswaps, rswaps.size() + 1u)) {
            rswaps.push_back(r);
            __atomic_store_n(&nremote, (int)rswaps.size(), __ATOMIC_RELEASE);
            pushed = true;
        }
    }
    if (!pushed) {
        if (shadow && (!r->d || !r->d->destroyed.load(std::memory_order_acquire))) {
            if (auto fn = __atomic_load_n(&tt_real_vkDestroySwapchainKHR, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; fn(dev, shadow, NULL); }
        }
        rswap_free(r, dev);
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    if (!tt_poke_copy(out, &shadow, sizeof shadow)) {
        rswap_rollback_poke_fail(r, dev, shadow);
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    TT_TRACE("vkCreateSwapchainKHR: %ux%u, %u images into window %p of another process, %s\n", r->w, r->h, count, hwnd,
             r->sync ? r->evfd >= 0 ? "explicit sync (DRM syncobj timelines)" : "explicit sync (DRM syncobj timelines, timed waits)" : "implicit sync");
    return VK_SUCCESS;
}
static VKT_WINAPI void tt_vk_special_vkDestroySwapchainKHR(VkDevice dev, VkSwapchainKHR s, const VkAllocationCallbacks *a)
{
    (void)a;
    rswap *r = NULL;
    if (__atomic_load_n(&nremote, __ATOMIC_ACQUIRE) && s) {
        tt::SysvScopedLock l(vk_lock);
        for (size_t i = 0; i < rswaps.size(); i++) {
            if (rswaps[i]->shadow == s && (!dev || !rswaps[i]->dev || rswaps[i]->dev == dev)) {
                r = rswaps[i];
                rswaps[i] = rswaps.back();
                rswaps.pop_back();
                __atomic_store_n(&nremote, (int)rswaps.size(), __ATOMIC_RELEASE);
                break;
            }
        }
    }
    if (!r) { if (dev != VK_NULL_HANDLE) wsi_destroy_swapchain(dev, s); return; }
    if (r->dev == VK_NULL_HANDLE) r->dev = dev;
    rswap_retire(r);
    if (dev != VK_NULL_HANDLE && (!r->d || !r->d->destroyed.load(std::memory_order_acquire))) {
        if (auto fn = __atomic_load_n(&tt_real_vkDestroySwapchainKHR, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; fn(dev, s, NULL); }
    }
    rswap_free(r, r->dev);
}
static VKT_WINAPI VkResult tt_vk_special_vkGetSwapchainImagesKHR(VkDevice dev, VkSwapchainKHR s, uint32_t *n, VkImage *out)
{
    uint32_t cap = 0;
    if (!n || !vk_can_write(n, sizeof *n) || (out && !tt_peek_copy(&cap, n, sizeof cap)))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (out && cap && !vk_can_write_array(out, cap))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    uint32_t k = 0;
    tt::guest_array<VkImage, 16> imgs(0);
    {
        rswap_ref r = rswap_of(s, dev);
        if (!r) {
            PFN_vkGetSwapchainImagesKHR fn = __atomic_load_n(&tt_real_vkGetSwapchainImagesKHR, __ATOMIC_ACQUIRE);
            if (!fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
            uint32_t local_n = cap;
            if (!out) {
                VkResult res;
                { vk_nosuspend ns; res = fn(dev, s, &local_n, NULL); }
                if (res >= 0 && !tt_poke_copy(n, &local_n, sizeof local_n)) return VK_ERROR_OUT_OF_HOST_MEMORY;
                if (__builtin_expect(tt_debug, 0)) wsi_log_swapchain_images(s, res, true, local_n);
                return res;
            }
            tt::guest_array<VkImage, 16> local_imgs(cap);
            if (cap && !local_imgs.p) return VK_ERROR_OUT_OF_HOST_MEMORY;
            VkResult res;
            { vk_nosuspend ns; res = fn(dev, s, &local_n, cap ? local_imgs.p : local_imgs.fixed); }
            if (res >= 0) {
                uint32_t written = local_n < cap ? local_n : cap;
                if ((written && !tt_poke_copy(out, local_imgs.p, (size_t)written * sizeof(VkImage))) ||
                    !tt_poke_copy(n, &local_n, sizeof local_n))
                    return VK_ERROR_OUT_OF_HOST_MEMORY;
            }
            if (__builtin_expect(tt_debug, 0)) wsi_log_swapchain_images(s, res, false, local_n);
            return res;
        }
        k = (uint32_t)r->images.size();
        if (out && k) {
            uint32_t copy_n = cap < k ? cap : k;
            if (copy_n) {
                if (copy_n > 16) {
                    size_t ibytes = 0;
                    if (!tt::checked_mul((size_t)copy_n, sizeof(VkImage), &ibytes)) return VK_ERROR_OUT_OF_HOST_MEMORY;
                    imgs.heap.reset(new (std::nothrow) VkImage[copy_n]);
                    imgs.p = imgs.heap.get();
                    if (!imgs.p) return VK_ERROR_OUT_OF_HOST_MEMORY;
                }
                for (uint32_t i = 0; i < copy_n; i++) imgs.p[i] = r->images[i].image;
            }
        }
    }   /* release rswap_ref before touching guest memory (H13G-7) */
    if (!out) {
        if (!tt_poke_copy(n, &k, sizeof k)) return VK_ERROR_OUT_OF_HOST_MEMORY;
        if (__builtin_expect(tt_debug, 0)) wsi_log_swapchain_images(s, VK_SUCCESS, true, k);
        return VK_SUCCESS;
    }
    uint32_t c = cap < k ? cap : k;
    if ((c && !tt_poke_copy(out, imgs.p, (size_t)c * sizeof(VkImage))) ||
        !tt_poke_copy(n, &c, sizeof c))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    VkResult res = c < k ? VK_INCOMPLETE : VK_SUCCESS;
    if (__builtin_expect(tt_debug, 0)) wsi_log_swapchain_images(s, res, false, c);
    return res;
}
static VkResult remote_acquire(rswap *r, VkDevice dev, uint64_t timeout, VkSemaphore sem, VkFence fence, uint32_t *idx)
{
    if (!r->d || r->d->destroyed.load(std::memory_order_acquire)) return VK_ERROR_DEVICE_LOST;
    if (!drain_nonblock(r)) return VK_ERROR_SURFACE_LOST_KHR;
    uint64_t start = 0, asked = 0;
    bool have_start = false;
    for (;;) {
        if (r->sync) sync_collect(r);
        int picked = -1; bool sub = false;
        {
            tt::SysvScopedLock l(r->mu);
            if (r->lost) return VK_ERROR_SURFACE_LOST_KHR;
            uint32_t k = (uint32_t)r->images.size();
            for (uint32_t j = 0; j < k; j++) {
                uint32_t i = (r->next + j) % k;
                if (!r->images[i].free_) continue;
                r->images[i].free_ = false; r->images[i].point = 0; r->next = (i + 1) % k;
                picked = (int)i;
                sub = r->suboptimal;
                break;
            }
        }
        if (picked >= 0) {
            uint32_t i = (uint32_t)picked;
            if (!r->d || r->d->destroyed.load(std::memory_order_acquire)) {
                tt::SysvScopedLock l(r->mu);
                r->images[i].free_ = true;
                r->wake_cv_locked();   /* r->cv is shared across reading/free-image/present_id waiters */
                return VK_ERROR_DEVICE_LOST;
            }
            if (sem) {
                VkImportSemaphoreFdInfoKHR si = { VK_STRUCTURE_TYPE_IMPORT_SEMAPHORE_FD_INFO_KHR, NULL, sem, VK_SEMAPHORE_IMPORT_TEMPORARY_BIT, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_SYNC_FD_BIT, -1 };
                VkResult ir = VK_ERROR_DEVICE_LOST;
                if (r->d->import_semaphore_fd) { vk_nosuspend ns; ir = r->d->import_semaphore_fd(dev, &si); }
                if (__builtin_expect(ir || tt_debug > 1, 0)) {
                    extern bool tt_trace_budget(unsigned *n, const char *what);
                    static unsigned acq_sem_n;
                    if (ir || tt_trace_budget(&acq_sem_n, "remote swapchain acquire"))
                        TT_TRACE("remote swapchain: acquire %u, semaphore import %d\n", i, ir);
                }
                if (ir != VK_SUCCESS) {
                    tt::SysvScopedLock l(r->mu);
                    r->images[i].free_ = true;
                    r->wake_cv_locked();
                    return ir < 0 ? ir : VK_ERROR_DEVICE_LOST;
                }
            }
            if (fence) {
                VkImportFenceFdInfoKHR fi = { VK_STRUCTURE_TYPE_IMPORT_FENCE_FD_INFO_KHR, NULL, fence, VK_FENCE_IMPORT_TEMPORARY_BIT, VK_EXTERNAL_FENCE_HANDLE_TYPE_SYNC_FD_BIT, -1 };
                VkResult ir = VK_ERROR_DEVICE_LOST;
                if (r->d->import_fence_fd) { vk_nosuspend ns; ir = r->d->import_fence_fd(dev, &fi); }
                if (__builtin_expect(ir || tt_debug > 1, 0)) {
                    extern bool tt_trace_budget(unsigned *n, const char *what);
                    static unsigned acq_fence_n;
                    if (ir || tt_trace_budget(&acq_fence_n, "remote swapchain acquire fence"))
                        TT_TRACE("remote swapchain: acquire %u, fence import %d\n", i, ir);
                }
                if (ir != VK_SUCCESS) {
                    tt::SysvScopedLock l(r->mu);
                    r->images[i].free_ = true;
                    r->wake_cv_locked();
                    return ir < 0 ? ir : VK_ERROR_DEVICE_LOST;
                }
            }
            *idx = i;
            return sub ? VK_SUBOPTIMAL_KHR : VK_SUCCESS;
        }
        if (!timeout) return VK_NOT_READY;
        uint64_t now_ns = tt_monotonic_100ns() * 100;
        if (!have_start) { start = now_ns; have_start = true; }
        uint64_t spent = now_ns >= start ? now_ns - start : 0;
        if (timeout != UINT64_MAX && spent >= timeout) return VK_TIMEOUT;
        uint64_t rem = timeout == UINT64_MAX ? 250000000ull : (timeout - spent);
        int ms = rem >= 250000000ull ? 250 : (int)((rem + 999999ull) / 1000000ull);
        if (ms < 1) ms = 1;
        /* The owner may be keeping this swapchain's newest frame for when its own presenter leaves
         * the window. With the frame on screen that pins two of three images: an application that
         * acquires a second image before presenting the first waited here for good. After a quarter
         * of a second without an image the owner is asked for the frame (it then is not shown when
         * the window becomes free: better than a hang). */
        if (spent >= asked + 250000000ull) {
            tt_xp_msg um = {}; um.op = XP_UNPARK;
            if (!tt_xp_send(r->sock, &um, sizeof um, -1)) {
                tt::SysvScopedLock l(r->mu);
                r->lost = true; r->wake_cv_locked();
                return VK_ERROR_SURFACE_LOST_KHR;
            }
            asked = spent;
        }
        if (__builtin_expect(tt_debug > 1, 0)) {
            extern bool tt_trace_budget(unsigned *n, const char *what);
            static unsigned acq_wait_n;
            if (tt_trace_budget(&acq_wait_n, "remote swapchain acquire wait"))
                TT_TRACE("remote swapchain: acquire waits for a released image (%zu images)\n", r->images.size());
        }
        if (!(r->sync ? sync_wait(r, ms) : drain(r, ms, true))) return VK_ERROR_SURFACE_LOST_KHR;
        if (r->hwnd && !tt_window_get(r->hwnd) && !tt_xwin_owner(r->hwnd, NULL)) {
            tt::SysvScopedLock l(r->mu);
            r->lost = true; r->wake_cv_locked();
            return VK_ERROR_SURFACE_LOST_KHR;
        }
    }
}
static inline HWND wsi_swapchain_hwnd(VkSwapchainKHR sc, VkDevice dev = VK_NULL_HANDLE)
{
    if (!sc) return NULL;
    unsigned gen = __atomic_load_n(&wsi_chains_gen, __ATOMIC_ACQUIRE);
    if (__builtin_expect(wsi_ext_cache.sc != sc || (dev && wsi_ext_cache.dev != dev) || wsi_ext_cache.gen != gen, 0))
        wsi_extent_cache_fill(sc, dev);
    return wsi_ext_cache.hwnd;
}
static inline bool wsi_swapchain_saw_rel(VkSwapchainKHR sc, VkDevice dev)
{
    if (!sc || !dev) return false;
    unsigned gen = __atomic_load_n(&wsi_chains_gen, __ATOMIC_ACQUIRE);
    if (__builtin_expect(wsi_ext_cache.sc != sc || wsi_ext_cache.dev != dev || wsi_ext_cache.gen != gen, 0))
        wsi_extent_cache_fill(sc, dev);
    return wsi_ext_cache.slot >= 0 && wsi_ext_cache.saw_rel;
}
/* Bounded-slice acquire for local Wayland swapchains: Mesa WSI can block indefinitely in
 * vkAcquireNextImage(2)KHR when a window is destroyed mid-wait while all images are in flight. */
static VkResult wsi_local_acquire(VkDevice dev, VkSwapchainKHR s, uint64_t timeout, VkSemaphore sem, VkFence fence,
                                  const VkAcquireNextImageInfoKHR *ai, uint32_t *idx)
{
    auto call = [&](uint64_t slice) -> VkResult {
        if (ai) {
            VkAcquireNextImageInfoKHR c = *ai;
            c.timeout = slice;
            auto fn = __atomic_load_n(&tt_real_vkAcquireNextImage2KHR, __ATOMIC_ACQUIRE);
            if (slice == 0) { vk_nosuspend ns; return fn(dev, &c, idx); }
            return fn(dev, &c, idx);
        }
        auto fn = __atomic_load_n(&tt_real_vkAcquireNextImageKHR, __ATOMIC_ACQUIRE);
        if (slice == 0) { vk_nosuspend ns; return fn(dev, s, slice, sem, fence, idx); }
        return fn(dev, s, slice, sem, fence, idx);
    };
    const uint64_t slice_max = 50000000ull;   /* 50 ms */
    if (timeout <= slice_max || !wsi_swapchain_hwnd(s, dev)) return call(timeout);
    VkResult r = call(slice_max);
    if (r != VK_TIMEOUT) return r;
    if (__builtin_expect(tt_wl_vulkan_any_dead(), 0) && wsi_window_gone(&s, 1, dev)) return VK_ERROR_SURFACE_LOST_KHR;
    const uint64_t rem_budget = timeout == UINT64_MAX ? UINT64_MAX : (timeout - slice_max);
    uint64_t start = timeout == UINT64_MAX ? 0 : clock_ns(CLOCK_MONOTONIC);
    for (bool first = true; ; first = false) {
        uint64_t rem = rem_budget;
        if (timeout != UINT64_MAX && !first) {
            uint64_t now = clock_ns(CLOCK_MONOTONIC);
            uint64_t spent = now >= start ? now - start : 0;
            if (spent >= rem_budget) return VK_TIMEOUT;
            rem = rem_budget - spent;
        }
        uint64_t slice = rem > slice_max ? slice_max : rem;
        r = call(slice);
        if (r != VK_TIMEOUT) return r;
        if (__builtin_expect(tt_wl_vulkan_any_dead(), 0) && wsi_window_gone(&s, 1, dev)) return VK_ERROR_SURFACE_LOST_KHR;
        if (timeout != UINT64_MAX && slice == rem) return VK_TIMEOUT;
    }
}
static VKT_WINAPI VkResult tt_vk_special_vkAcquireNextImageKHR(VkDevice dev, VkSwapchainKHR s, uint64_t timeout, VkSemaphore sem, VkFence fence, uint32_t *idx)
{
    if (!idx || !vk_can_write(idx, sizeof *idx)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (__builtin_expect(tt_wl_vulkan_any_dead(), 0) && wsi_window_gone(&s, 1, dev, true)) return VK_ERROR_SURFACE_LOST_KHR;
    uint32_t local_idx = 0;
    VkResult res;
    {
        rswap_ref r = rswap_of(s, dev);
        if (!r) {
            res = wsi_local_acquire(dev, s, timeout, sem, fence, NULL, &local_idx);
            if (res == VK_SUCCESS && wsi_extent_suboptimal(s, dev, timeout > 0)) res = VK_SUBOPTIMAL_KHR;
            if ((res == VK_SUCCESS || res == VK_SUBOPTIMAL_KHR) && !tt_poke_copy(idx, &local_idx, sizeof local_idx))
                return VK_ERROR_OUT_OF_HOST_MEMORY;
            return wsi_acquire_result("vkAcquireNextImageKHR", res);
        }
        res = remote_acquire(r.get(), dev, timeout, sem, fence, &local_idx);
        if ((res == VK_SUCCESS || res == VK_SUBOPTIMAL_KHR) && !tt_poke_copy(idx, &local_idx, sizeof local_idx)) {
            tt::SysvScopedLock l(r->mu);
            if (local_idx < r->images.size()) {
                r->images[local_idx].free_ = true;
                r->wake_cv_locked();
            }
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
    }
    return res;
}
static VKT_WINAPI VkResult tt_vk_special_vkAcquireNextImage2KHR(VkDevice dev, const VkAcquireNextImageInfoKHR *ai, uint32_t *idx)
{
    VkAcquireNextImageInfoKHR ai_copy = {};
    if (!vk_read_val(ai, &ai_copy) || (ai_copy.pNext && !vk_pnext_readable(ai_copy.pNext)) ||
        !idx || !vk_can_write(idx, sizeof *idx))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (__builtin_expect(tt_wl_vulkan_any_dead(), 0) && wsi_window_gone(&ai_copy.swapchain, 1, dev, true)) return VK_ERROR_SURFACE_LOST_KHR;
    uint32_t local_idx = 0;
    VkResult res;
    {
        rswap_ref r = rswap_of(ai_copy.swapchain, dev);
        if (!r) {
            res = wsi_local_acquire(dev, ai_copy.swapchain, ai_copy.timeout, ai_copy.semaphore, ai_copy.fence, &ai_copy, &local_idx);
            if (res == VK_SUCCESS && wsi_extent_suboptimal(ai_copy.swapchain, dev, ai_copy.timeout > 0)) res = VK_SUBOPTIMAL_KHR;
            if ((res == VK_SUCCESS || res == VK_SUBOPTIMAL_KHR) && !tt_poke_copy(idx, &local_idx, sizeof local_idx))
                return VK_ERROR_OUT_OF_HOST_MEMORY;
            return wsi_acquire_result("vkAcquireNextImage2KHR", res);
        }
        res = remote_acquire(r.get(), dev, ai_copy.timeout, ai_copy.semaphore, ai_copy.fence, &local_idx);
        if ((res == VK_SUCCESS || res == VK_SUBOPTIMAL_KHR) && !tt_poke_copy(idx, &local_idx, sizeof local_idx)) {
            tt::SysvScopedLock l(r->mu);
            if (local_idx < r->images.size()) {
                r->images[local_idx].free_ = true;
                r->wake_cv_locked();
            }
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
    }
    return res;
}
/* The pNext chain of a vkQueuePresentKHR for some of its swapchains (`pos`: their indices in the
 * call): every structure with one entry per swapchain is rebuilt with those entries only, in the
 * new order; structures about the present as a whole are copied. The swapchains of this process's
 * own windows in a present that also has remote ones used to be presented with their present
 * fences only: present ids, per-present modes, timing requests and regions were lost (a
 * vkWaitForPresentKHR on the id never came back). */
namespace {
struct present_chain {
    struct counted { VkStructureType sType; const void *pNext; uint32_t swapchainCount; const void *entries; };   /* the layout they share */
    std::optional<std::deque<counted>> counted_links;
    std::optional<std::deque<std::vector<char>>> arrays;
    VkDeviceGroupPresentInfoKHR group;
    VkFrameBoundaryEXT boundary;
    const void *head = NULL;
};
size_t present_entry_size(VkStructureType t)
{
    switch ((int)t) {
    case VK_STRUCTURE_TYPE_PRESENT_REGIONS_KHR: return sizeof(VkPresentRegionKHR);
    case VK_STRUCTURE_TYPE_PRESENT_TIMES_INFO_GOOGLE: return sizeof(VkPresentTimeGOOGLE);
    case VK_STRUCTURE_TYPE_PRESENT_ID_KHR: case VK_STRUCTURE_TYPE_PRESENT_ID_2_KHR: return sizeof(uint64_t);
    case VK_STRUCTURE_TYPE_SWAPCHAIN_PRESENT_FENCE_INFO_KHR: return sizeof(VkFence);
    case VK_STRUCTURE_TYPE_SWAPCHAIN_PRESENT_MODE_INFO_KHR: return sizeof(VkPresentModeKHR);
    case VK_STRUCTURE_TYPE_PRESENT_TIMINGS_INFO_EXT: return sizeof(VkPresentTimingInfoEXT);
    default: return 0;
    }
}
bool slice_present_chain(const void *chain, const std::vector<uint32_t> &pos, present_chain *out)
{
    const void **tail = &out->head;
    auto slice = [&](const void *entries, uint32_t have, size_t size, const void **dst) -> bool {
        *dst = NULL;
        if (!entries) return true;
        size_t arr_bytes = 0;
        if (!tt::checked_mul(pos.size(), size, &arr_bytes) ||
            !vk_try_opt_deque_init(out->arrays) ||
            !tt::try_deque_push_ok(*out->arrays, arr_bytes))
            return false;
        out->arrays->emplace_back(arr_bytes);   /* zeroed: an entry the application's array does not have */
        for (size_t k = 0; k < pos.size(); k++) {
            if (pos[k] < have) {
                size_t off = 0;
                if (!tt::checked_mul((size_t)pos[k], size, &off) ||
                    !tt_peek_copy(out->arrays->back().data() + k * size, (const char *)entries + off, size))
                    return false;
            }
        }
        *dst = out->arrays->back().data();
        return true;
    };
    const VkBaseInStructure *slow = (const VkBaseInStructure *)chain;
    const VkBaseInStructure *fast = slow;
    bool adv = false;
    while (fast) {
        VkBaseInStructure hdr = {};
        if (!vk_read_val(fast, &hdr)) return false;
        size_t size = present_entry_size(hdr.sType);
        if (size) {
            present_chain::counted c = {};
            if (!tt_peek_copy(&c, fast, sizeof c)) return false;
            const void *arr = NULL;
            if (!slice(c.entries, c.swapchainCount, size, &arr)) return false;
            if (!vk_try_opt_deque_init(out->counted_links) || !tt::try_deque_push_ok(*out->counted_links)) return false;
            out->counted_links->push_back({ c.sType, NULL, (uint32_t)pos.size(), arr });
            *tail = &out->counted_links->back(); tail = &out->counted_links->back().pNext;
        } else if (hdr.sType == VK_STRUCTURE_TYPE_DEVICE_GROUP_PRESENT_INFO_KHR) {
            if (!tt_peek_copy(&out->group, fast, sizeof out->group)) return false;
            out->group.pNext = NULL;
            const void *arr = NULL;
            if (!slice(out->group.pDeviceMasks, out->group.swapchainCount, sizeof(uint32_t), &arr)) return false;
            out->group.pDeviceMasks = (const uint32_t *)arr;
            out->group.swapchainCount = out->group.pDeviceMasks ? (uint32_t)pos.size() : 0;
            *tail = &out->group; tail = &out->group.pNext;
        } else if (hdr.sType == VK_STRUCTURE_TYPE_FRAME_BOUNDARY_EXT) {
            if (!tt_peek_copy(&out->boundary, fast, sizeof out->boundary)) return false;
            out->boundary.pNext = NULL;
            *tail = &out->boundary; tail = &out->boundary.pNext;
        } else if (__builtin_expect(tt_debug, 0)) {
            static unsigned vk_pnext_n;
            if (::tt_trace_budget(&vk_pnext_n, "vkQueuePresentKHR unsupported pNext"))
                TT_TRACE("vkQueuePresentKHR: structure %d is not passed on to the swapchains presented apart from another process's window\n", (int)hdr.sType);
        }
        fast = hdr.pNext;
        if (adv && slow) {
            VkBaseInStructure shdr = {};
            if (!vk_read_val(slow, &shdr)) return false;
            slow = shdr.pNext;
            if (fast && fast == slow) return false;
        }
        adv = !adv;
    }
    return true;
}
}
static bool xp_stats;   /* tt_xp_stats(), asked once at the start (tt_vk_host_env_init) */
static __attribute__((noinline, cold)) VkResult remote_queue_present(VkQueue q, const VkPresentInfoKHR *pi)
{
    VkPresentInfoKHR pi_copy = {};
    if (!vk_read_val(pi, &pi_copy))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    const uint32_t nsc = pi_copy.swapchainCount;
    size_t pti_bytes = 0, rs_bytes = 0;
    if ((nsc && (!vk_can_read_array(pi_copy.pSwapchains, nsc) ||
                 !vk_can_read_array(pi_copy.pImageIndices, nsc) ||
                 (pi_copy.pResults && !vk_can_write_array(pi_copy.pResults, nsc)) ||
                 !tt::checked_mul((size_t)nsc, sizeof(VkPresentTimingInfoEXT), &pti_bytes) ||
                 !tt::checked_mul((size_t)nsc, sizeof(rswap_ref), &rs_bytes))) ||
        !vk_can_read_array(pi_copy.pWaitSemaphores, pi_copy.waitSemaphoreCount))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    tt::guest_array<VkSwapchainKHR, 8> scs_arr(nsc);
    tt::guest_array<uint32_t, 8> idxs_arr(nsc);
    tt::guest_array<VkSemaphore, 16> waits_arr(pi_copy.waitSemaphoreCount);
    if ((nsc && (!scs_arr.p || !idxs_arr.p)) || (pi_copy.waitSemaphoreCount && !waits_arr.p))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    VkSwapchainKHR *scs = scs_arr.p;
    uint32_t *idxs = idxs_arr.p;
    VkSemaphore *waits = waits_arr.p;
    if (nsc && (!scs_arr.read(pi_copy.pSwapchains, nsc) || !idxs_arr.read(pi_copy.pImageIndices, nsc)))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (pi_copy.waitSemaphoreCount && !waits_arr.read(pi_copy.pWaitSemaphores, pi_copy.waitSemaphoreCount))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    /* Snapshot all per-swapchain pNext inputs BEFORE taking any rswap_ref (H13G-7). */
    tt::guest_array<VkFence, 8> pf_fences(nsc); uint32_t pf_count = 0;
    tt::guest_array<VkPresentModeKHR, 8> pm_modes(nsc); uint32_t pm_count = 0;
    tt::guest_array<uint64_t, 8> pid1_ids(nsc); uint32_t pid1_count = 0;
    tt::guest_array<uint64_t, 8> pid2_ids(nsc); uint32_t pid2_count = 0;
    tt::guest_array<VkPresentTimingInfoEXT, 8> pti_infos(nsc); uint32_t pti_count = 0;
    if (nsc && (!pf_fences.p || !pm_modes.p || !pid1_ids.p || !pid2_ids.p || !pti_infos.p))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    const VkBaseInStructure *pslow = (const VkBaseInStructure *)pi_copy.pNext;
    const VkBaseInStructure *pfast = pslow;
    bool padv = false;
    while (pfast) {
        VkBaseInStructure hdr = {};
        if (!vk_read_val(pfast, &hdr)) return VK_ERROR_OUT_OF_HOST_MEMORY;
        if (hdr.sType == VK_STRUCTURE_TYPE_SWAPCHAIN_PRESENT_FENCE_INFO_KHR) {
            VkSwapchainPresentFenceInfoKHR s = {};
            if (!tt_peek_copy(&s, pfast, sizeof s)) return VK_ERROR_OUT_OF_HOST_MEMORY;
            pf_count = 0;
            if (s.pFences && s.swapchainCount) {
                uint32_t c = s.swapchainCount < nsc ? s.swapchainCount : nsc;
                if (c && !pf_fences.read(s.pFences, c)) return VK_ERROR_OUT_OF_HOST_MEMORY;
                pf_count = c;
            }
        } else if (hdr.sType == VK_STRUCTURE_TYPE_SWAPCHAIN_PRESENT_MODE_INFO_KHR) {
            VkSwapchainPresentModeInfoKHR s = {};
            if (!tt_peek_copy(&s, pfast, sizeof s)) return VK_ERROR_OUT_OF_HOST_MEMORY;
            pm_count = 0;
            if (s.pPresentModes && s.swapchainCount) {
                uint32_t c = s.swapchainCount < nsc ? s.swapchainCount : nsc;
                if (c && !pm_modes.read(s.pPresentModes, c)) return VK_ERROR_OUT_OF_HOST_MEMORY;
                pm_count = c;
            }
        } else if (hdr.sType == VK_STRUCTURE_TYPE_PRESENT_ID_KHR) {
            VkPresentIdKHR s = {};
            if (!tt_peek_copy(&s, pfast, sizeof s)) return VK_ERROR_OUT_OF_HOST_MEMORY;
            pid1_count = 0;
            if (s.pPresentIds && s.swapchainCount) {
                uint32_t c = s.swapchainCount < nsc ? s.swapchainCount : nsc;
                if (c && !pid1_ids.read(s.pPresentIds, c)) return VK_ERROR_OUT_OF_HOST_MEMORY;
                pid1_count = c;
            }
        } else if (hdr.sType == VK_STRUCTURE_TYPE_PRESENT_ID_2_KHR) {
            VkPresentId2KHR s = {};
            if (!tt_peek_copy(&s, pfast, sizeof s)) return VK_ERROR_OUT_OF_HOST_MEMORY;
            pid2_count = 0;
            if (s.pPresentIds && s.swapchainCount) {
                uint32_t c = s.swapchainCount < nsc ? s.swapchainCount : nsc;
                if (c && !pid2_ids.read(s.pPresentIds, c)) return VK_ERROR_OUT_OF_HOST_MEMORY;
                pid2_count = c;
            }
        } else if (hdr.sType == VK_STRUCTURE_TYPE_PRESENT_TIMINGS_INFO_EXT) {
            VkPresentTimingsInfoEXT s = {};
            if (!tt_peek_copy(&s, pfast, sizeof s)) return VK_ERROR_OUT_OF_HOST_MEMORY;
            pti_count = 0;
            if (s.pTimingInfos && s.swapchainCount) {
                uint32_t c = s.swapchainCount < nsc ? s.swapchainCount : nsc;
                if (c && !pti_infos.read(s.pTimingInfos, c)) return VK_ERROR_OUT_OF_HOST_MEMORY;
                pti_count = c;
            }
        }
        pfast = hdr.pNext;
        if (padv && pslow) {
            VkBaseInStructure shdr = {};
            if (!vk_read_val(pslow, &shdr)) return VK_ERROR_OUT_OF_HOST_MEMORY;
            pslow = shdr.pNext;
            if (pfast && pfast == pslow) return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        padv = !padv;
    }
    VkPresentInfoKHR pi_safe = pi_copy;
    if (nsc) { pi_safe.pSwapchains = scs; pi_safe.pImageIndices = idxs; }
    if (pi_safe.waitSemaphoreCount) pi_safe.pWaitSemaphores = waits;
    wsi_mark_presented_slow(pi_safe.pSwapchains, nsc);
    tt::guest_array<rswap_ref, 4> rs_arr(nsc);
    if (nsc && !rs_arr.p) return VK_ERROR_OUT_OF_HOST_MEMORY;
    rswap_ref *rs = rs_arr.p;
    auto drop_rs = [&]() { for (uint32_t k = 0; k < nsc; k++) rs[k].reset(); };
    rswap *first = NULL;
    for (uint32_t i = 0; i < nsc; i++) {
        rs[i] = rswap_of(scs[i]);
        if (!first && rs[i]) first = rs[i].get();
    }
    if (!first) return wsi_present_result(&pi_safe, local_queue_present(q, &pi_safe, &pi_safe));
    if (!first->d || first->d->destroyed.load(std::memory_order_acquire)) return VK_ERROR_DEVICE_LOST;
    /* the rendering this present waits for: an empty submission with a fence. Implicit sync (and
     * swapchains of this process's own windows in the same call, presented without semaphores below)
     * waits for it here; with explicit sync on every swapchain the fence leaves as a sync file and
     * becomes each frame's acquire point, which the compositor waits for. */
    VkDevice dev = first->d->dev;
    const bool stats = xp_stats;
    uint64_t wall0 = stats ? clock_ns(CLOCK_MONOTONIC) : 0, cpu0 = stats ? clock_ns(CLOCK_THREAD_CPUTIME_ID) : 0;
    bool cpu_wait = false, waited = false;   /* waited: one of the fallbacks waited although nothing should */
    for (uint32_t i = 0; i < nsc && !cpu_wait; i++) cpu_wait = !rs[i] || !rs[i]->sync;
    tt::guest_array<VkPipelineStageFlags, 8> stages_arr(pi_safe.waitSemaphoreCount);
    if (pi_safe.waitSemaphoreCount && !stages_arr.p) { drop_rs(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
    VkPipelineStageFlags *stages = stages_arr.p;
    for (uint32_t i = 0; i < pi_safe.waitSemaphoreCount; i++) stages[i] = VK_PIPELINE_STAGE_ALL_COMMANDS_BIT;
    VkSubmitInfo si = { VK_STRUCTURE_TYPE_SUBMIT_INFO, NULL, pi_safe.waitSemaphoreCount, waits, stages };
    bool lost;
    {   /* lost (owner gone, or a failed fence wait below: the fence may still be pending and must not be submitted again) */
        tt::SysvScopedLock l(first->mu);
        lost = first->lost;
    }
    if (lost) { drop_rs(); return wsi_present_result(&pi_safe, wsi_lost_present(q, &pi_safe)); }
    VkResult res;
    { vk_nosuspend ns; res = __atomic_load_n(&tt_real_vkQueueSubmit, __ATOMIC_ACQUIRE)(q, 1, &si, first->fence); }
    if (res != VK_SUCCESS) return res;
    struct scoped_fd {
        int fd = -1;
        ~scoped_fd() { reset(); }
        void reset() { if (fd >= 0) { close(fd); fd = -1; } }
    } sync_file;   /* -1: the rendering is done */
    if (!cpu_wait) {   /* the export resets the fence (copy transference) */
        VkFenceGetFdInfoKHR gi = { VK_STRUCTURE_TYPE_FENCE_GET_FD_INFO_KHR, NULL, first->fence, VK_EXTERNAL_FENCE_HANDLE_TYPE_SYNC_FD_BIT };
        VkResult gr = VK_ERROR_DEVICE_LOST;
        if (first->d->get_fence_fd) { vk_nosuspend ns; gr = first->d->get_fence_fd(dev, &gi, &sync_file.fd); }
        if (gr != VK_SUCCESS) { sync_file.reset(); cpu_wait = true; }
    }
    if (cpu_wait) {
        VkResult wr = __atomic_load_n(&tt_real_vkWaitForFences, __ATOMIC_ACQUIRE)(dev, 1, &first->fence, VK_TRUE, 10000000000ull);
        if (wr != VK_SUCCESS) {   /* still pending (GPU hang) or device lost: a reset or the next submit with it is invalid */
            {
                tt::SysvScopedLock l(first->mu);
                first->lost = true; first->wake_cv_locked();
            }   /* the semaphores were waited by the submit above; the present fences still have to signal */
            drop_rs();
            return wsi_present_result(&pi_safe, wsi_lost_present(q, &pi_safe, true, wr == VK_ERROR_DEVICE_LOST ? VK_ERROR_DEVICE_LOST : VK_ERROR_SURFACE_LOST_KHR));
        }
        { vk_nosuspend ns; __atomic_load_n(&tt_real_vkResetFences, __ATOMIC_ACQUIRE)(dev, 1, &first->fence); }
    }
    if (stats) {
        pollfd sp = { sync_file.fd, POLLIN, 0 };
        if (!cpu_wait && sync_file.fd >= 0 && poll(&sp, 1, 0) == 0) first->st_pending++;
    }
    VkResult worst = VK_SUCCESS;
    tt::guest_array<VkResult, 8> results_local_arr(nsc);
    if (nsc && !results_local_arr.p) { drop_rs(); return VK_ERROR_OUT_OF_HOST_MEMORY; }
    VkResult *results_local = results_local_arr.p;
    if (nsc) memset(results_local, 0, (size_t)nsc * sizeof(VkResult));
    /* VK_KHR_swapchain_maintenance1 present fences: the presents' resources are free again once the
     * GPU work is done and the owner has the images (DXVK waits for them before reusing a frame).
     * After a wait on the CPU that is now; with explicit sync nothing has waited, so the fence gets
     * the submission's own sync file. (It used to be signalled at once here too: an application
     * that then destroyed the present's semaphores did so under a pending batch.) */
    std::vector<VkSwapchainKHR> local_sc; std::vector<uint32_t> local_idx; std::vector<uint32_t> local_pos;
    for (uint32_t i = 0; i < nsc; i++) {
        rswap *r = rs[i].get();
        VkResult one = VK_SUCCESS;
        if (r) {
            uint64_t guest_pid = 0;
            if (i < pid2_count && pid2_ids.p[i]) guest_pid = pid2_ids.p[i];
            else if (i < pid1_count && pid1_ids.p[i]) guest_pid = pid1_ids.p[i];
            const VkPresentTimingInfoEXT *ti = (i < pti_count) ? &pti_infos.p[i] : NULL;
            tt_xp_msg m = {}; m.op = XP_PRESENT; m.id = idxs[i];
            uint32_t pmode = (i < pm_count) ? (uint32_t)pm_modes.p[i] : (uint32_t)r->mode;
            m.flags = pmode & 0xFFFFu;
            m.stamp = wall0;
            bool was_lost = false, sub = false;
            uint64_t pt = 0;
            {
                tt::SysvScopedLock l(r->mu);
                was_lost = r->lost;
                sub = r->suboptimal;
                if (r->sync && !was_lost) pt = ++r->serial;
                bool rec_timing = (r->timing_queue_cap > 0) && (!ti || ti->presentStageQueries != 0);
                bool want_fb = (guest_pid != 0) || (ti != NULL && ti->presentStageQueries != 0) || (r->timing_queue_cap > 0);
                if (want_fb && !was_lost && vk_try_opt_deque_init(r->pending_timings) && tt::try_deque_push_ok(*r->pending_timings)) {
                    m.flags |= XPP_FEEDBACK;
                    m.modifier = guest_pid;
                    rpending p = {};
                    p.present_id = guest_pid;
                    p.target_time = ti ? ti->targetTime : 0;
                    p.stage_queries = ti ? ti->presentStageQueries : 0;
                    p.time_domain_id = ti ? ti->timeDomainId : 1;
                    p.record_timing = rec_timing;
                    r->pending_timings->push_back(p);
                }
            }
            if (pt) {
                m.point = pt;
                /* a point that cannot be made would hold the owner's surface up for good: nothing is sent */
                if (!so_set_point(sync_drm(), r->carrier, r->acquire, m.point, sync_file.fd, &waited)) {
                    tt::SysvScopedLock l(r->mu);
                    r->lost = true; r->wake_cv_locked();
                    was_lost = true;
                } else {
                    tt::SysvScopedLock l(r->mu);
                    if (m.id < r->images.size()) r->images[m.id].point = m.point;
                }
            }
            if (__builtin_expect(tt_debug > 1, 0)) {
                extern bool tt_trace_budget(unsigned *n, const char *what);
                static unsigned pres_n;
                if (tt_trace_budget(&pres_n, "remote swapchain present"))
                    TT_TRACE("remote swapchain: present image %u, point %llu\n", m.id, (unsigned long long)m.point);
            }
            if (was_lost || !tt_xp_send(r->sock, &m, sizeof m, -1)) {
                tt::SysvScopedLock l(r->mu);
                r->lost = true; r->wake_cv_locked();
                one = VK_ERROR_SURFACE_LOST_KHR;
            } else if (sub) one = VK_SUBOPTIMAL_KHR;
            if (i < pf_count && pf_fences.p[i]) {
                if (!r->d || r->d->destroyed.load(std::memory_order_acquire)) {
                    one = VK_ERROR_DEVICE_LOST;
                } else {
                    int pfd = -1;
                    if (sync_file.fd >= 0 && (pfd = fcntl(sync_file.fd, F_DUPFD_CLOEXEC, 0)) < 0) {   /* no fd to give it: the fence may only be signalled once the work is done */
                        pollfd wp = { sync_file.fd, POLLIN, 0 };
                        waited = true;
                        tt_poll_eintr(&wp, 1, 10000);
                    }
                    VkImportFenceFdInfoKHR fi = { VK_STRUCTURE_TYPE_IMPORT_FENCE_FD_INFO_KHR, NULL, pf_fences.p[i], VK_FENCE_IMPORT_TEMPORARY_BIT, VK_EXTERNAL_FENCE_HANDLE_TYPE_SYNC_FD_BIT, pfd };
                    VkResult ir = VK_ERROR_DEVICE_LOST;
                    if (r->d->import_fence_fd) { vk_nosuspend ns; ir = r->d->import_fence_fd(dev, &fi); }
                    if (ir != VK_SUCCESS) {
                        if (pfd >= 0) close(pfd);   /* the import takes the fd only when it succeeds */
                        if (sync_file.fd >= 0 && !waited) {
                            pollfd wp = { sync_file.fd, POLLIN, 0 };
                            waited = true;
                            tt_poll_eintr(&wp, 1, 10000);
                        }
                        PFN_vkQueueSubmit submit = __atomic_load_n(&tt_real_vkQueueSubmit, __ATOMIC_ACQUIRE);
                        if (submit) {
                            VkSubmitInfo esi = { VK_STRUCTURE_TYPE_SUBMIT_INFO };
                            vk_nosuspend ns;
                            submit(q, 1, &esi, pf_fences.p[i]);
                        }
                        if (one >= 0) one = ir < 0 ? ir : VK_ERROR_DEVICE_LOST;
                    }
                }
            }
        } else {
            if (!tt::try_vec_grow(local_sc, local_sc.size() + 1) ||
                !tt::try_vec_grow(local_idx, local_idx.size() + 1) ||
                !tt::try_vec_grow(local_pos, local_pos.size() + 1)) {
                one = VK_ERROR_OUT_OF_HOST_MEMORY;
            } else {
                local_sc.push_back(scs[i]); local_idx.push_back(idxs[i]); local_pos.push_back(i);
                continue;
            }
        }
        results_local[i] = one;
        if ((one < 0 && worst >= 0) || (one > 0 && worst == VK_SUCCESS)) worst = one;
    }
    sync_file.reset();
    if (stats) {
        uint64_t wall = clock_ns(CLOCK_MONOTONIC) - wall0, cpu = clock_ns(CLOCK_THREAD_CPUTIME_ID) - cpu0;
        first->st_n++; first->st_wall += wall; first->st_cpu += cpu;
        if (cpu_wait || waited) first->st_waits++;
        if (wall > first->st_wall_max) first->st_wall_max = wall;
        if (cpu > first->st_cpu_max) first->st_cpu_max = cpu;
    }
    drop_rs();   /* release all rswap_ref before slice_present_chain/local_queue_present (H13G-7) */
    if (!local_sc.empty()) {   /* the semaphores were waited for above */
        tt::guest_array<VkResult, 8> lr_arr(local_sc.size());
        present_chain chain;   /* their entries of the per-swapchain structures (ids, fences, modes, timings, regions) */
        if (!lr_arr.p || !slice_present_chain(pi_safe.pNext, local_pos, &chain)) {
            for (size_t k = 0; k < local_pos.size(); k++) results_local[local_pos[k]] = VK_ERROR_OUT_OF_HOST_MEMORY;
            if (worst >= 0) worst = VK_ERROR_OUT_OF_HOST_MEMORY;
        } else {
            memset(lr_arr.p, 0, local_sc.size() * sizeof(VkResult));
            VkPresentInfoKHR p = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, chain.head, 0, NULL, (uint32_t)local_sc.size(), local_sc.data(), local_idx.data(), lr_arr.p };
            VkResult r2 = local_queue_present(q, &p, &p);
            for (size_t k = 0; k < local_sc.size(); k++) results_local[local_pos[k]] = lr_arr.p[k];
            if (r2 < 0 || (worst == VK_SUCCESS && r2 != VK_SUCCESS)) worst = r2;
        }
    }
    if (pi_copy.pResults && nsc) tt_poke_copy(pi_copy.pResults, results_local, (size_t)nsc * sizeof(VkResult));
    return wsi_present_result(&pi_safe, worst);
}
/* the window of a live swapchain, of this process or of another one (frame_trace.cpp) */
HWND tt_vk_swapchain_window(VkSwapchainKHR s)
{
    if (rswap_ref r = rswap_of(s)) return r->hwnd;
    tt::SysvScopedLock l(wsi_lock);
    for (const auto &c : wsi_chains) if (c.sc == s) return c.hwnd;
    return NULL;
}
static inline VkResult wsi_queue_present(VkQueue q, const VkPresentInfoKHR *pi, const VkPresentInfoKHR &pi_hdr)
{
    if (__builtin_expect(!__atomic_load_n(&nremote, __ATOMIC_ACQUIRE), 1))
        return wsi_present_result(pi, local_queue_present(q, pi, &pi_hdr));
    return remote_queue_present(q, pi);
}
static bool wsi_gamma_possible(VkDevice dev, const VkSwapchainCreateInfoKHR *ci)
{
    dev_ref d = dev_of(dev);
    if (!d) return false;
    VkSurfaceCapabilitiesKHR caps = {};
    VkImageFormatProperties p;
    const VkImageUsageFlags usage = ci->imageUsage | VK_GAMMA_USAGE;
    VkResult rc;
    { vk_nosuspend ns; rc = __atomic_load_n(&tt_real_vkGetPhysicalDeviceSurfaceCapabilitiesKHR, __ATOMIC_ACQUIRE)(d->pd, ci->surface, &caps); }
    if (rc != VK_SUCCESS || (caps.supportedUsageFlags & usage) != usage) return false;
    {
        vk_nosuspend ns;
        rc = __atomic_load_n(&tt_real_vkGetPhysicalDeviceImageFormatProperties, __ATOMIC_ACQUIRE)(d->pd, ci->imageFormat, VK_IMAGE_TYPE_2D,
            VK_IMAGE_TILING_OPTIMAL, usage, 0, &p);
    }
    return rc == VK_SUCCESS;
}
static vk_gamma *wsi_gamma_new(VkDevice dev, const VkSwapchainCreateInfoKHR *ci, VkSwapchainKHR sc)
{
    dev_ref d = dev_of(dev);
    if (!d) return NULL;
    VkPhysicalDeviceMemoryProperties mem;
    auto props = __atomic_load_n(&tt_real_vkGetPhysicalDeviceQueueFamilyProperties, __ATOMIC_ACQUIRE);
    uint32_t n = 0;
    {
        vk_nosuspend ns;
        __atomic_load_n(&tt_real_vkGetPhysicalDeviceMemoryProperties, __ATOMIC_ACQUIRE)(d->pd, &mem);
        props(d->pd, &n, NULL);
    }
    std::vector<VkQueueFamilyProperties> qf;
    if (n) {
        if (!tt::try_vec_grow(qf, n)) return NULL;
        qf.resize(n);
        { vk_nosuspend ns; props(d->pd, &n, qf.data()); }
    }
    std::vector<vk_queue_family> draw;
    for (const vk_queue_family &f : d->families) {
        if (f.index < n && (qf[f.index].queueFlags & VK_QUEUE_GRAPHICS_BIT)) {
            if (!tt::try_vec_grow(draw, draw.size() + 1u)) return NULL;
            draw.push_back(f);
        }
    }
    return vk_gamma_new(dev, __atomic_load_n(&tt_real_vkGetDeviceProcAddr, __ATOMIC_ACQUIRE), mem, std::move(draw), ci, sc);
}
/* a present while a gamma ramp is on (gamma.h): the images go through it first. A swapchain from before the ramp is shown as it is, with
 * VK_SUBOPTIMAL_KHR: the next one has the usage the ramp needs. shortcut: swapchains on another process's window have no ramp. */
static __attribute__((noinline)) VkResult wsi_gamma_present(VkQueue q, const VkPresentInfoKHR &pi)
{
    const uint32_t n = pi.swapchainCount;
    if ((n && (!vk_can_read_array(pi.pSwapchains, n) || !vk_can_read_array(pi.pImageIndices, n))) ||
        !vk_can_read_array(pi.pWaitSemaphores, pi.waitSemaphoreCount))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    tt::guest_array<VkSwapchainKHR, 64> scs_arr(n);
    tt::guest_array<uint32_t, 64> idx_arr(n);
    tt::guest_array<VkSemaphore, 16> waits_arr(pi.waitSemaphoreCount);
    tt::guest_array<uint8_t, 64> renew_arr(n);
    if ((n && (!scs_arr.p || !idx_arr.p || !renew_arr.p)) || (pi.waitSemaphoreCount && !waits_arr.p))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    VkSwapchainKHR *scs = scs_arr.p;
    uint32_t *idx = idx_arr.p;
    VkSemaphore *waits = waits_arr.p;
    if (n) memset(renew_arr.p, 0, n);
    if ((n && (!scs_arr.read(pi.pSwapchains, n) || !idx_arr.read(pi.pImageIndices, n))) ||
        (pi.waitSemaphoreCount && !waits_arr.read(pi.pWaitSemaphores, pi.waitSemaphoreCount)))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    VkPresentInfoKHR p = pi;
    if (n) { p.pSwapchains = scs; p.pImageIndices = idx; }
    if (pi.waitSemaphoreCount) p.pWaitSemaphores = waits;
    VkSemaphore last_done = VK_NULL_HANDLE;
    {
        wsi_present_guard present_guard;
        int mark = wsi_mark_presented(scs, n);
        if (__builtin_expect(mark > 0, 0) && (mark == 1 || !__atomic_load_n(&nremote, __ATOMIC_ACQUIRE))) {
            present_guard.leave();
            return wsi_present_result(&p, mark == 2 ? wsi_lost_present(q, &p) : wsi_unseen_present(q, &p));
        }
        const unsigned gen = __atomic_load_n(&wsi_chains_gen, __ATOMIC_ACQUIRE);
        for (uint32_t i = 0; i < n; i++) {
            vk_gamma *g = NULL;
            const bool cached = scs[i] && wsi_ext_cache.sc == scs[i] && wsi_ext_cache.gen == gen;
            if (cached && !wsi_ext_cache.has_gamma) {
                if (wsi_ext_cache.slot >= 0 && !wsi_ext_cache.gamma_no) renew_arr.p[i] = 1;
                continue;
            }
            {
                tt::SysvScopedLock l(wsi_lock);
                const wsi_chain *hit = NULL;
                if (cached && wsi_ext_cache.slot >= 0 && (size_t)wsi_ext_cache.slot < wsi_chains.size() &&
                    wsi_chains[(size_t)wsi_ext_cache.slot].sc == scs[i])
                    hit = &wsi_chains[(size_t)wsi_ext_cache.slot];
                else {
                    for (const auto &c : wsi_chains) if (c.sc == scs[i]) { hit = &c; break; }
                }
                if (hit) {
                    if (hit->destroyed) continue;
                    g = hit->gamma;
                    if (g) vk_gamma_ref(g);
                    else if (!hit->gamma_no) renew_arr.p[i] = 1;
                }
            }
            if (g) {
                /* chain each gamma pass on the previous done semaphore (Vulkan §7.4); vk_gamma_draw scopes tt_nosuspend tightly */
                VkSemaphore cur_done = VK_NULL_HANDLE;
                const uint32_t nw = last_done ? 1u : pi.waitSemaphoreCount;
                const VkSemaphore *w = last_done ? &last_done : waits;
                if (vk_gamma_draw(g, q, idx[i], nw, w, &cur_done)) last_done = cur_done;
                vk_gamma_unref(g);
            }
        }
    }   /* release present_guard before wsi_queue_present (local_queue_present acquires its own single guard) */
    if (last_done) { p.waitSemaphoreCount = 1; p.pWaitSemaphores = &last_done; }
    VkResult r = wsi_queue_present(q, &p, p);
    for (uint32_t i = 0; i < n; i++)
        if (renew_arr.p[i]) {
            uint32_t cur = 0;
            if (p.pResults && tt_peek_u32(&p.pResults[i], &cur) && (VkResult)cur == VK_SUCCESS)
                tt_poke((uint32_t *)&p.pResults[i], (uint32_t)VK_SUBOPTIMAL_KHR);
            if (r == VK_SUCCESS) r = VK_SUBOPTIMAL_KHR;
        }
    return r;
}
static __attribute__((noinline)) bool vk_validate_present_pnext(const void *pnext)
{
    const VkBaseInStructure *slow = (const VkBaseInStructure *)pnext;
    const VkBaseInStructure *fast = slow;
    bool adv = false;
    while (fast) {
        VkBaseInStructure hdr;
        if (!vk_read_val(fast, &hdr)) return false;
        size_t sz = ext_pnext_node_size(hdr.sType);
        if (sz > sizeof hdr && !vk_can_read(fast, sz)) return false;
        switch ((int)hdr.sType) {
        case VK_STRUCTURE_TYPE_SWAPCHAIN_PRESENT_FENCE_INFO_KHR: {
            VkSwapchainPresentFenceInfoKHR s;
            if (!vk_read_val((const VkSwapchainPresentFenceInfoKHR *)fast, &s) ||
                !vk_can_read_array(s.pFences, s.swapchainCount))
                return false;
            break;
        }
        case VK_STRUCTURE_TYPE_SWAPCHAIN_PRESENT_MODE_INFO_KHR: {
            VkSwapchainPresentModeInfoKHR s;
            if (!vk_read_val((const VkSwapchainPresentModeInfoKHR *)fast, &s) ||
                !vk_can_read_array(s.pPresentModes, s.swapchainCount))
                return false;
            break;
        }
        case VK_STRUCTURE_TYPE_PRESENT_ID_KHR:
        case VK_STRUCTURE_TYPE_PRESENT_ID_2_KHR: {
            VkPresentIdKHR s;
            if (!vk_read_val((const VkPresentIdKHR *)fast, &s) ||
                (s.swapchainCount && s.pPresentIds && !vk_can_read_array(s.pPresentIds, s.swapchainCount)))
                return false;
            break;
        }
        case VK_STRUCTURE_TYPE_PRESENT_TIMINGS_INFO_EXT: {
            VkPresentTimingsInfoEXT s;
            if (!vk_read_val((const VkPresentTimingsInfoEXT *)fast, &s) ||
                !vk_can_read_array(s.pTimingInfos, s.swapchainCount))
                return false;
            break;
        }
        case VK_STRUCTURE_TYPE_PRESENT_TIMES_INFO_GOOGLE: {
            VkPresentTimesInfoGOOGLE s;
            if (!vk_read_val((const VkPresentTimesInfoGOOGLE *)fast, &s) ||
                (s.swapchainCount && s.pTimes && !vk_can_read_array(s.pTimes, s.swapchainCount)))
                return false;
            break;
        }
        case VK_STRUCTURE_TYPE_PRESENT_REGIONS_KHR: {
            VkPresentRegionsKHR s;
            if (!vk_read_val((const VkPresentRegionsKHR *)fast, &s)) return false;
            if (s.swapchainCount && s.pRegions) {
                if (!vk_can_read_array(s.pRegions, s.swapchainCount)) return false;
                for (uint32_t i = 0; i < s.swapchainCount; i++) {
                    VkPresentRegionKHR reg;
                    if (!vk_read_val(&s.pRegions[i], &reg) ||
                        (reg.rectangleCount && reg.pRectangles &&
                         !vk_can_read_array(reg.pRectangles, reg.rectangleCount)))
                        return false;
                }
            }
            break;
        }
        case VK_STRUCTURE_TYPE_DEVICE_GROUP_PRESENT_INFO_KHR: {
            VkDeviceGroupPresentInfoKHR s;
            if (!vk_read_val((const VkDeviceGroupPresentInfoKHR *)fast, &s) ||
                !vk_can_read_array(s.pDeviceMasks, s.swapchainCount))
                return false;
            break;
        }
        default:
            break;
        }
        fast = hdr.pNext;
        if (adv && slow) {
            VkBaseInStructure shdr;
            if (!vk_read_val(slow, &shdr)) return false;
            slow = shdr.pNext;
            if (fast && fast == slow) return false;
        }
        adv = !adv;
    }
    return true;
}
static inline bool vk_validate_present_info(const VkPresentInfoKHR &pi_hdr)
{
    if (pi_hdr.swapchainCount) {
        if (!vk_can_read_array(pi_hdr.pSwapchains, pi_hdr.swapchainCount) ||
            !vk_can_read_array(pi_hdr.pImageIndices, pi_hdr.swapchainCount))
            return false;
        if (pi_hdr.pResults && !vk_can_write_array(pi_hdr.pResults, pi_hdr.swapchainCount))
            return false;
    }
    if (pi_hdr.waitSemaphoreCount &&
        !vk_can_read_array(pi_hdr.pWaitSemaphores, pi_hdr.waitSemaphoreCount))
        return false;
    if (__builtin_expect(pi_hdr.pNext != NULL, 0) && !vk_validate_present_pnext(pi_hdr.pNext))
        return false;
    return true;
}
static VKT_WINAPI VkResult tt_vk_special_vkQueuePresentKHR(VkQueue q, const VkPresentInfoKHR *pi)
{
    VkPresentInfoKHR pi_hdr = {};
    if (!vk_read_val(pi, &pi_hdr) || !vk_validate_present_info(pi_hdr))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (__builtin_expect(tt_wl_vulkan_any_dead(), 0) && wsi_window_gone(pi_hdr.pSwapchains, pi_hdr.swapchainCount)) return wsi_lost_present(q, pi);
    wsi_present_check(pi, pi_hdr);
    if (__builtin_expect(__atomic_load_n(&tt_gamma_on, __ATOMIC_ACQUIRE), 0)) return wsi_gamma_present(q, pi_hdr);
    return wsi_queue_present(q, pi, pi_hdr);
}
/* VK_KHR_swapchain_maintenance1: acquired images given back unpresented */
static VkResult remote_release(VkDevice dev, const VkReleaseSwapchainImagesInfoKHR *ri, PFN_vkReleaseSwapchainImagesKHR real)
{
    VkReleaseSwapchainImagesInfoKHR info;
    if (!vk_read_val(ri, &info) ||
        !vk_can_read_array(info.pImageIndices, info.imageIndexCount) ||
        (info.pNext && !vk_pnext_readable(info.pNext)))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    rswap_ref r = rswap_of(info.swapchain, dev);
    if (!r) { if (!real) return VK_ERROR_EXTENSION_NOT_PRESENT; vk_nosuspend ns; return real(dev, &info); }
    if (r->d && r->d->destroyed.load(std::memory_order_acquire)) return VK_ERROR_DEVICE_LOST;
    tt::guest_array<uint32_t, 64> idx_arr(info.imageIndexCount);
    if (info.imageIndexCount) {
        if (!idx_arr.p || !idx_arr.read(info.pImageIndices, info.imageIndexCount))
            return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    uint32_t *idxs = idx_arr.p;
    {
        tt::SysvScopedLock l(r->mu);
        uint32_t freed = 0;
        for (uint32_t i = 0; i < info.imageIndexCount; i++)
            if (idxs[i] < r->images.size()) { r->images[idxs[i]].free_ = true; r->images[idxs[i]].point = 0; freed++; }
        if (freed) r->wake_cv_locked();   /* r->cv is shared across reading/free-image/present_id waiters */
    }
    return VK_SUCCESS;
}
static VKT_WINAPI VkResult tt_vk_special_vkReleaseSwapchainImagesKHR(VkDevice dev, const VkReleaseSwapchainImagesInfoKHR *ri) { return remote_release(dev, ri, __atomic_load_n(&tt_real_vkReleaseSwapchainImagesKHR, __ATOMIC_ACQUIRE)); }
static VKT_WINAPI VkResult tt_vk_special_vkReleaseSwapchainImagesEXT(VkDevice dev, const VkReleaseSwapchainImagesInfoKHR *ri) { return remote_release(dev, ri, __atomic_load_n(&tt_real_vkReleaseSwapchainImagesEXT, __ATOMIC_ACQUIRE)); }
static uint64_t rswap_refresh_ns(rswap *r)
{
    uint32_t ns;
    { tt::SysvScopedLock l(r->mu); ns = r->refresh_ns; }
    if (ns) return ns;
    tt_vblank_info vb = {};
    tt_vblank_query(vk_window_monitor(r->hwnd), tt_vblank_now(), &vb);
    return vb.period_ns > 0 ? (uint64_t)vb.period_ns : 16666667ull;
}
static __attribute__((noinline)) VkResult remote_wait_present(rswap *r, uint64_t id, uint64_t timeout)
{
    if (r->d && r->d->destroyed.load(std::memory_order_acquire)) return VK_ERROR_DEVICE_LOST;
    if (!drain_nonblock(r)) return VK_ERROR_SURFACE_LOST_KHR;
    {
        tt::SysvScopedLock l(r->mu);
        if (r->lost) return VK_ERROR_SURFACE_LOST_KHR;
        if (id == 0 || r->completed_present_id >= id) return VK_SUCCESS;
        if (timeout == 0) return VK_TIMEOUT;
    }
    uint64_t start = clock_ns(CLOCK_MONOTONIC);
    for (;;) {
        uint64_t now = clock_ns(CLOCK_MONOTONIC);
        uint64_t spent = now >= start ? now - start : 0;
        if (timeout != UINT64_MAX && spent >= timeout) return VK_TIMEOUT;
        uint64_t rem_ns = timeout == UINT64_MAX ? 50000000ull : (timeout - spent);
        int slice_ms = rem_ns >= 50000000ull ? 50 : (int)((rem_ns + 999999ull) / 1000000ull);
        if (slice_ms < 1) slice_ms = 1;

        bool do_poll = false;
        {
            tt::UnwindUndo wait_undo(nullptr, rswap_cv_wait_undo, /*at_end=*/true);
            tt::SysvScopedLock l(r->mu);
            if (r->lost) return VK_ERROR_SURFACE_LOST_KHR;
            if (r->completed_present_id >= id) return VK_SUCCESS;
            r->polling.drop_ended([](pid_t) {});
            if (!r->polling.idle() || r->reading || !tt::try_vec_grow(r->polling.tids, r->polling.tids.size() + 1u)) {
                uint64_t wait_ns = rem_ns < 50000000ull ? rem_ns : 50000000ull;
                timespec ts = mono_deadline(wait_ns);
                r->cv_waiters++;
                __atomic_add_fetch(&r->alive_refs, 1u, __ATOMIC_RELAXED);
                wait_undo.held(r);
                pthread_cond_clockwait(&r->cv, &r->mu, CLOCK_MONOTONIC, &ts);
                r->cv_waiters--;
                wait_undo.end();
                (void)__atomic_sub_fetch(&r->alive_refs, 1u, __ATOMIC_ACQ_REL);
                if (r->lost) return VK_ERROR_SURFACE_LOST_KHR;
                if (r->completed_present_id >= id) return VK_SUCCESS;
            } else {
                r->polling.tids.push_back(rswap_tid());
                do_poll = true;
            }
        }
        if (do_poll) {
            pollfd p = { r->sock, POLLIN, 0 };
            tt_poll_eintr(&p, 1, slice_ms);
            bool ok = drain_nonblock(r);
            {
                tt::SysvScopedLock l(r->mu);
                r->polling.leave(rswap_tid());
                r->wake_cv_locked();
                if (!ok || r->lost) return VK_ERROR_SURFACE_LOST_KHR;
                if (r->completed_present_id >= id) return VK_SUCCESS;
            }
        } else {
            if (!drain_nonblock(r)) return VK_ERROR_SURFACE_LOST_KHR;
            tt::SysvScopedLock l(r->mu);
            if (r->lost) return VK_ERROR_SURFACE_LOST_KHR;
            if (r->completed_present_id >= id) return VK_SUCCESS;
        }
        if (r->hwnd && !tt_window_get(r->hwnd) && !tt_xwin_owner(r->hwnd, NULL)) {
            tt::SysvScopedLock l(r->mu);
            r->lost = true;
            r->wake_cv_locked();
            return VK_ERROR_SURFACE_LOST_KHR;
        }
    }
}
/* Bounded-slice wait for local Wayland swapchains: Mesa WSI blocks forever in vkWaitForPresentKHR
 * when the surface is hidden/unmapped (!ww->shown) or destroyed mid-wait. */
static __attribute__((noinline)) VkResult wsi_local_wait_present_sysv(VkDevice dev, VkSwapchainKHR s, uint64_t id, uint64_t timeout, const VkPresentWait2InfoKHR *wi)
{
    auto call = [&](uint64_t slice) -> VkResult {
        if (wi) {
            VkPresentWait2InfoKHR c = *wi;
            c.timeout = slice;
            auto fn = __atomic_load_n(&tt_real_vkWaitForPresent2KHR, __ATOMIC_ACQUIRE);
            if (!fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
            if (slice == 0) { vk_nosuspend ns; return fn(dev, s, &c); }
            return fn(dev, s, &c);
        }
        auto fn = __atomic_load_n(&tt_real_vkWaitForPresentKHR, __ATOMIC_ACQUIRE);
        if (!fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
        if (slice == 0) { vk_nosuspend ns; return fn(dev, s, id, slice); }
        return fn(dev, s, id, slice);
    };
    if (wi) { timeout = wi->timeout; id = wi->presentId; }
    HWND hwnd = wsi_swapchain_hwnd(s, dev);
    if (!hwnd) return call(timeout);
    auto check_win = [&]() -> int {   /* 0 mapped, 1 unmapped or the frame has ended here, -1 destroyed */
        if (__builtin_expect(tt_wl_vulkan_any_dead(), 0) && wsi_window_gone(&s, 1, dev)) return -1;
        tt_window *w = tt_window_get(hwnd);
        if (!w) return -1;
        bool vis = true;
        tt_window *cur = w;
        for (int d = 0; cur && d < 64; d++) {
            if (cur->destroyed) return -1;
            if (!cur->visible || cur->no_redraw) vis = false;
            if (__atomic_load_n(&cur->wl, __ATOMIC_ACQUIRE) || !cur->parent) break;
            cur = tt_window_get(cur->parent);
        }
        if (!cur || cur->destroyed) return -1;
        if (__builtin_expect(w->minimized || cur->minimized || __atomic_load_n(&wsi_any_unseen, __ATOMIC_RELAXED), 0) && wsi_unseen_done(s, dev, id)) return 1;
        tt_wl_window *ww = __atomic_load_n(&cur->wl, __ATOMIC_ACQUIRE);
        if (ww) return (!vis || tt_wl_shown_state(ww) == 0) ? 1 : 0;
        return (tt_wl_available() && (w != cur || cur->message_only)) ? 1 : 0;
    };
    int st = check_win();
    if (st < 0) return VK_ERROR_SURFACE_LOST_KHR;
    if (st > 0) {
        VkResult r = call(0);
        return r == VK_TIMEOUT ? VK_SUCCESS : r;
    }
    if (timeout == 0) return call(0);
    const uint64_t slice_max = 50000000ull;   /* 50 ms */
    uint64_t start = timeout == UINT64_MAX ? 0 : clock_ns(CLOCK_MONOTONIC);
    for (bool first = true; ; first = false) {
        uint64_t rem = timeout;
        if (timeout != UINT64_MAX && !first) {
            uint64_t now = clock_ns(CLOCK_MONOTONIC);
            uint64_t spent = now >= start ? now - start : 0;
            if (spent >= timeout) return VK_TIMEOUT;
            rem = timeout - spent;
        }
        uint64_t slice = rem > slice_max ? slice_max : rem;
        VkResult r = call(slice);
        if (r != VK_TIMEOUT) return r;
        st = check_win();
        if (st < 0) return VK_ERROR_SURFACE_LOST_KHR;
        if (st > 0) return VK_SUCCESS;
        if (timeout != UINT64_MAX && slice == rem) return VK_TIMEOUT;
    }
}
static VKT_WINAPI __attribute__((noinline)) VkResult wsi_local_wait_present(VkDevice dev, VkSwapchainKHR s, uint64_t id, uint64_t timeout, const VkPresentWait2InfoKHR *wi)
{
    return wsi_local_wait_present_sysv(dev, s, id, timeout, wi);
}
static VKT_WINAPI __attribute__((noinline, cold)) VkResult wsi_local_wait_present2_null(VkDevice dev, VkSwapchainKHR s)
{
    auto fn = __atomic_load_n(&tt_real_vkWaitForPresent2KHR, __ATOMIC_ACQUIRE);
    if (!fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
    VkResult r;
    { vk_nosuspend ns; r = fn(dev, s, NULL); }
    return wsi_wait_result("vkWaitForPresent2KHR", r);
}
static VKT_WINAPI __attribute__((noinline)) VkResult wsi_wait_present_remote_or_local(VkDevice dev, VkSwapchainKHR s, uint64_t id, uint64_t timeout)
{
    rswap_ref r = rswap_of(s, dev);
    if (!r) return wsi_wait_result("vkWaitForPresentKHR", wsi_local_wait_present_sysv(dev, s, id, timeout, NULL));
    return wsi_wait_result("vkWaitForPresentKHR", remote_wait_present(r.get(), id, timeout));
}
static VKT_WINAPI __attribute__((noinline)) VkResult wsi_wait_present2_remote_or_local(VkDevice dev, VkSwapchainKHR s, const VkPresentWait2InfoKHR *wi)
{
    rswap_ref r = rswap_of(s, dev);
    if (!r) {
        if (!wi) {
            auto fn = __atomic_load_n(&tt_real_vkWaitForPresent2KHR, __ATOMIC_ACQUIRE);
            if (!fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
            VkResult res;
            { vk_nosuspend ns; res = fn(dev, s, NULL); }
            return wsi_wait_result("vkWaitForPresent2KHR", res);
        }
        return wsi_wait_result("vkWaitForPresent2KHR", wsi_local_wait_present_sysv(dev, s, 0, wi->timeout, wi));
    }
    if (!wi) return VK_SUCCESS;
    return wsi_wait_result("vkWaitForPresent2KHR", remote_wait_present(r.get(), wi->presentId, wi->timeout));
}
/* Real Wayland wp_presentation feedback via XP_PRESENTED */
static VKT_WINAPI TT_NOSP VkResult tt_vk_special_vkWaitForPresentKHR(VkDevice dev, VkSwapchainKHR s, uint64_t id, uint64_t timeout)
{
    if (__builtin_expect(tt_wl_vulkan_any_dead(), 0) && wsi_window_gone(&s, 1, dev)) return VK_ERROR_SURFACE_LOST_KHR;
    if (__builtin_expect(__atomic_load_n(&nremote, __ATOMIC_ACQUIRE) != 0 && s != VK_NULL_HANDLE, 0))
        return wsi_wait_present_remote_or_local(dev, s, id, timeout);
    return wsi_wait_result("vkWaitForPresentKHR", wsi_local_wait_present(dev, s, id, timeout, NULL));
}
static VKT_WINAPI TT_NOSP VkResult tt_vk_special_vkWaitForPresent2KHR(VkDevice dev, VkSwapchainKHR s, const VkPresentWait2InfoKHR *wi)
{
    if (__builtin_expect(tt_wl_vulkan_any_dead(), 0) && wsi_window_gone(&s, 1, dev)) return VK_ERROR_SURFACE_LOST_KHR;
    VkPresentWait2InfoKHR wi_copy = {};
    if (wi && !vk_read_val(wi, &wi_copy)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (__builtin_expect(__atomic_load_n(&nremote, __ATOMIC_ACQUIRE) != 0 && s != VK_NULL_HANDLE, 0))
        return wsi_wait_present2_remote_or_local(dev, s, wi ? &wi_copy : NULL);
    if (!wi) return wsi_local_wait_present2_null(dev, s);
    return wsi_wait_result("vkWaitForPresent2KHR", wsi_local_wait_present(dev, s, 0, wi_copy.timeout, &wi_copy));
}
static VKT_WINAPI void tt_vk_special_vkSetHdrMetadataEXT(VkDevice dev, uint32_t count, const VkSwapchainKHR *scs, const VkHdrMetadataEXT *md)
{
    static_assert(sizeof(VkHdrMetadataEXT) == (TT_64 ? 64 : 56), "VkHdrMetadataEXT ABI");
    PFN_vkSetHdrMetadataEXT real_fn = __atomic_load_n(&tt_real_vkSetHdrMetadataEXT, __ATOMIC_ACQUIRE);
    if (!dev || !real_fn || !count ||
        !vk_can_read_array(scs, count) ||
        !vk_can_read_array(md, count))
        return;
    tt::guest_array<VkSwapchainKHR, 8> sc_arr(count);
    tt::guest_array<VkHdrMetadataEXT, 8> md_arr(count);
    if (!sc_arr.p || !md_arr.p || !sc_arr.read(scs, count) || !md_arr.read(md, count))
        return;
    VkSwapchainKHR *sc_buf = sc_arr.p;
    VkHdrMetadataEXT *md_buf = md_arr.p;
    uint32_t out_n = 0;
    for (uint32_t i = 0; i < count; i++) {
        if (!sc_buf[i]) continue;
        rswap_ref r = rswap_of(sc_buf[i], dev);
        VkSwapchainKHR target = !r ? sc_buf[i] : r->shadow;
        if (!target) continue;
        sc_buf[out_n] = target;
        if (out_n != i) md_buf[out_n] = md_buf[i];
        md_buf[out_n].pNext = NULL;
        out_n++;
    }
    if (out_n) { vk_nosuspend ns; real_fn(dev, out_n, sc_buf, md_buf); }
}
static __attribute__((noinline)) VkResult wsi_local_swapchain_status_sysv(VkDevice dev, VkSwapchainKHR s)
{
    auto fn = __atomic_load_n(&tt_real_vkGetSwapchainStatusKHR, __ATOMIC_ACQUIRE);
    if (!fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
    VkResult res;
    { vk_nosuspend ns; res = fn(dev, s); }
    if (res == VK_SUCCESS && wsi_extent_suboptimal(s, dev)) res = VK_SUBOPTIMAL_KHR;
    return wsi_result("vkGetSwapchainStatusKHR", res);
}
static VKT_WINAPI __attribute__((noinline)) VkResult wsi_local_swapchain_status(VkDevice dev, VkSwapchainKHR s)
{
    return wsi_local_swapchain_status_sysv(dev, s);
}
static VKT_WINAPI __attribute__((noinline)) VkResult wsi_swapchain_status_remote_or_local(VkDevice dev, VkSwapchainKHR s)
{
    rswap_ref r = rswap_of(s, dev);
    if (!r) return wsi_local_swapchain_status_sysv(dev, s);
    if (r->d && r->d->destroyed.load(std::memory_order_acquire)) return VK_ERROR_DEVICE_LOST;
    if (!drain_nonblock(r.get())) return VK_ERROR_SURFACE_LOST_KHR;
    tt::SysvScopedLock l(r->mu);
    return r->lost ? VK_ERROR_SURFACE_LOST_KHR : r->suboptimal ? VK_SUBOPTIMAL_KHR : VK_SUCCESS;
}
static VKT_WINAPI TT_NOSP VkResult tt_vk_special_vkGetSwapchainStatusKHR(VkDevice dev, VkSwapchainKHR s)
{
    if (__builtin_expect(tt_wl_vulkan_any_dead(), 0) && wsi_window_gone(&s, 1, dev)) return VK_ERROR_SURFACE_LOST_KHR;
    if (__builtin_expect(__atomic_load_n(&nremote, __ATOMIC_ACQUIRE) != 0 && s != VK_NULL_HANDLE, 0))
        return wsi_swapchain_status_remote_or_local(dev, s);
    return wsi_local_swapchain_status(dev, s);
}
static VKT_WINAPI VkResult tt_vk_special_vkSetSwapchainPresentTimingQueueSizeEXT(VkDevice dev, VkSwapchainKHR s, uint32_t size)
{
    rswap_ref r = rswap_of(s, dev);
    if (!r) {
        auto fn = __atomic_load_n(&tt_real_vkSetSwapchainPresentTimingQueueSizeEXT, __ATOMIC_ACQUIRE);
        if (!fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
        VkResult res;
        { vk_nosuspend ns; res = fn(dev, s, size); }
        return wsi_result("vkSetSwapchainPresentTimingQueueSizeEXT", res);
    }
    if (r->d && r->d->destroyed.load(std::memory_order_acquire)) return VK_ERROR_DEVICE_LOST;
    tt::SysvScopedLock l(r->mu);
    if (r->lost) return VK_ERROR_OUT_OF_DATE_KHR;
    r->timing_queue_cap = size;
    if (r->past_timings) while (r->past_timings->size() > size) r->past_timings->pop_front();
    if (size == 0 && r->pending_timings) r->pending_timings->clear();
    return VK_SUCCESS;
}
static __attribute__((noinline)) VkResult wsi_local_timing_props_sysv(VkDevice dev, VkSwapchainKHR s, VkSwapchainTimingPropertiesEXT *props, uint64_t *counter)
{
    PFN_vkGetSwapchainTimingPropertiesEXT real_fn = __atomic_load_n(&tt_real_vkGetSwapchainTimingPropertiesEXT, __ATOMIC_ACQUIRE);
    if (!real_fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
    VkResult raw;
    { vk_nosuspend ns; raw = real_fn(dev, s, props, counter); }
    VkResult res = wsi_result("vkGetSwapchainTimingPropertiesEXT", raw);
    if (res == VK_SUCCESS) {
        uint64_t ref_ns = 0, ref_iv = 0;
        if (!tt_peek_copy(&ref_ns, &props->refreshDuration, sizeof ref_ns) ||
            !tt_peek_copy(&ref_iv, &props->refreshInterval, sizeof ref_iv))
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        if (ref_ns == 0) {
            tt_vblank_info vb = {};
            tt_vblank_query(vk_window_monitor(wsi_swapchain_hwnd(s, dev)), tt_vblank_now(), &vb);
            if (vb.period_ns > 0 && (ref_iv == UINT64_MAX || vb.anchored)) {
                uint64_t fb = (uint64_t)vb.period_ns;
                if (!tt_poke_copy(&props->refreshDuration, &fb, sizeof fb))
                    return VK_ERROR_OUT_OF_HOST_MEMORY;
            }
        }
    }
    return res;
}
static VKT_WINAPI __attribute__((noinline)) VkResult wsi_local_timing_props(VkDevice dev, VkSwapchainKHR s, VkSwapchainTimingPropertiesEXT *props, uint64_t *counter)
{
    return wsi_local_timing_props_sysv(dev, s, props, counter);
}
static VKT_WINAPI __attribute__((noinline)) VkResult wsi_timing_props_remote_or_local(VkDevice dev, VkSwapchainKHR s, VkSwapchainTimingPropertiesEXT *props, uint64_t *counter)
{
    rswap_ref r = rswap_of(s, dev);
    if (!r) return wsi_local_timing_props_sysv(dev, s, props, counter);
    if (r->d && r->d->destroyed.load(std::memory_order_acquire)) return VK_ERROR_DEVICE_LOST;
    if (!drain_nonblock(r.get())) return VK_ERROR_OUT_OF_DATE_KHR;
    uint64_t ref_ns = rswap_refresh_ns(r.get());
    bool lost = false;
    uint64_t cnt = 0;
    {
        tt::SysvScopedLock l(r->mu);
        lost = r->lost;
        cnt = r->timing_props_counter;
    }
    if (lost) return VK_ERROR_OUT_OF_DATE_KHR;
    r.reset();   /* release rswap_ref before guest writes (H13G-7) */
    uint64_t zero = 0;
    if (!tt_poke_copy(&props->refreshDuration, &ref_ns, sizeof ref_ns) ||
        !tt_poke_copy(&props->refreshInterval, &zero, sizeof zero))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (counter && !tt_poke_copy(counter, &cnt, sizeof cnt)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    return VK_SUCCESS;
}
static VKT_WINAPI TT_NOSP VkResult tt_vk_special_vkGetSwapchainTimingPropertiesEXT(VkDevice dev, VkSwapchainKHR s, VkSwapchainTimingPropertiesEXT *props, uint64_t *counter)
{
    if (!props) return VK_ERROR_OUT_OF_HOST_MEMORY;
    VkSwapchainTimingPropertiesEXT p_snap = {};
    if (!vk_can_write(props, sizeof *props) || !vk_read_val(props, &p_snap) ||
        (p_snap.pNext && !vk_pnext_writable(p_snap.pNext)))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (counter && !vk_can_write(counter, sizeof *counter))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (__builtin_expect(__atomic_load_n(&nremote, __ATOMIC_ACQUIRE) != 0 && s != VK_NULL_HANDLE, 0))
        return wsi_timing_props_remote_or_local(dev, s, props, counter);
    return wsi_local_timing_props(dev, s, props, counter);
}
static VKT_WINAPI __attribute__((noinline)) VkResult wsi_local_time_domains(VkDevice dev, VkSwapchainKHR s, VkSwapchainTimeDomainPropertiesEXT *props, uint64_t *counter)
{
    return wsi_swapchain_time_domains(dev, s, props, counter);
}
static VKT_WINAPI __attribute__((noinline)) VkResult wsi_time_domains_remote_or_local(VkDevice dev, VkSwapchainKHR s, VkSwapchainTimeDomainPropertiesEXT *props, uint64_t *counter)
{
    rswap_ref r = rswap_of(s, dev);
    if (!r) return wsi_swapchain_time_domains(dev, s, props, counter);
    if (r->d && r->d->destroyed.load(std::memory_order_acquire)) return VK_ERROR_DEVICE_LOST;
    if (counter && !vk_can_write(counter, sizeof *counter)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    VkSwapchainTimeDomainPropertiesEXT pin = {};
    bool fill = false;
    if (props) {
        if (!vk_can_write(props, sizeof *props) || !tt_peek_copy(&pin, props, sizeof pin)) return VK_ERROR_OUT_OF_HOST_MEMORY;
        fill = pin.pTimeDomains != NULL || pin.pTimeDomainIds != NULL;
        if (fill && pin.timeDomainCount > 0) {
            if ((pin.pTimeDomains && !vk_can_write(pin.pTimeDomains, sizeof *pin.pTimeDomains)) ||
                (pin.pTimeDomainIds && !vk_can_write(pin.pTimeDomainIds, sizeof *pin.pTimeDomainIds)))
                return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
    }
    if (!drain_nonblock(r.get())) return VK_ERROR_OUT_OF_DATE_KHR;
    bool lost = false;
    uint64_t cnt = 0;
    {
        tt::SysvScopedLock l(r->mu);
        lost = r->lost;
        cnt = r->time_domains_counter;
    }
    if (lost) return VK_ERROR_OUT_OF_DATE_KHR;
    r.reset();   /* release rswap_ref before guest writes (H13G-7) */
    if (counter && !tt_poke_copy(counter, &cnt, sizeof cnt)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (!props) return VK_SUCCESS;
    uint32_t one = 1;
    if (!fill) {
        if (!tt_poke_copy(&props->timeDomainCount, &one, sizeof one)) return VK_ERROR_OUT_OF_HOST_MEMORY;
        return VK_SUCCESS;
    }
    if (pin.timeDomainCount == 0) return VK_INCOMPLETE;
    VkTimeDomainKHR qpc = VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR;
    uint64_t dom_id = 1;
    if (pin.pTimeDomains && !tt_poke_copy(pin.pTimeDomains, &qpc, sizeof qpc)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (pin.pTimeDomainIds && !tt_poke_copy(pin.pTimeDomainIds, &dom_id, sizeof dom_id)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (!tt_poke_copy(&props->timeDomainCount, &one, sizeof one)) return VK_ERROR_OUT_OF_HOST_MEMORY;
    return VK_SUCCESS;
}
static VKT_WINAPI TT_NOSP VkResult tt_vk_special_vkGetSwapchainTimeDomainPropertiesEXT(VkDevice dev, VkSwapchainKHR s, VkSwapchainTimeDomainPropertiesEXT *props, uint64_t *counter)
{
    if (__builtin_expect(__atomic_load_n(&nremote, __ATOMIC_ACQUIRE) != 0 && s != VK_NULL_HANDLE, 0))
        return wsi_time_domains_remote_or_local(dev, s, props, counter);
    return wsi_local_time_domains(dev, s, props, counter);
}
static VKT_WINAPI VkResult tt_vk_special_vkGetPastPresentationTimingEXT(VkDevice dev, const VkPastPresentationTimingInfoEXT *info, VkPastPresentationTimingPropertiesEXT *props)
{
    VkPastPresentationTimingInfoEXT info_copy = {};
    rswap_ref r;
    if (info) {
        if (!vk_read_val(info, &info_copy)) return VK_ERROR_OUT_OF_HOST_MEMORY;
        r = rswap_of(info_copy.swapchain, dev);
    }
    if (!r) {
        VkPastPresentationTimingPropertiesEXT props_in = {};
        if (props) {
            if (!vk_can_write(props, sizeof *props) || !tt_peek_copy(&props_in, props, sizeof props_in))
                return VK_ERROR_OUT_OF_HOST_MEMORY;
            if (props_in.pPresentationTimings && props_in.presentationTimingCount > 0) {
                size_t pbytes = 0;
                if (!tt::checked_mul((size_t)props_in.presentationTimingCount, sizeof(VkPastPresentationTimingEXT), &pbytes) ||
                    !vk_can_write(props_in.pPresentationTimings, pbytes))
                    return VK_ERROR_OUT_OF_HOST_MEMORY;
                for (uint32_t i = 0; i < props_in.presentationTimingCount; i++) {
                    VkPastPresentationTimingEXT item_in = {};
                    if (!tt_peek_copy(&item_in, &props_in.pPresentationTimings[i], sizeof item_in))
                        return VK_ERROR_OUT_OF_HOST_MEMORY;
                    if (item_in.pPresentStages && item_in.presentStageCount > 0) {
                        size_t sbytes = 0;
                        if (!tt::checked_mul((size_t)item_in.presentStageCount, sizeof(VkPresentStageTimeEXT), &sbytes) ||
                            !vk_can_write(item_in.pPresentStages, sbytes))
                            return VK_ERROR_OUT_OF_HOST_MEMORY;
                    }
                }
            }
        }
        VkResult res;
        { vk_nosuspend ns; res = __atomic_load_n(&tt_real_vkGetPastPresentationTimingEXT, __ATOMIC_ACQUIRE)(dev, info, props); }
        if ((res == VK_SUCCESS || res == VK_INCOMPLETE) && props) {
            VkPastPresentationTimingPropertiesEXT props_out = {};
            if (!tt_peek_copy(&props_out, props, sizeof props_out))
                return VK_ERROR_OUT_OF_HOST_MEMORY;
            if (props_out.pPresentationTimings && props_out.presentationTimingCount > 0) {
                bool saw_rel = info ? wsi_swapchain_saw_rel(info_copy.swapchain, dev) : false;
                bool have_mono_bias = false, have_raw_bias = false;
                int64_t mono_bias = 0, raw_bias = 0;
                for (uint32_t i = 0; i < props_out.presentationTimingCount; i++) {
                    VkPastPresentationTimingEXT item = {};
                    if (!tt_peek_copy(&item, &props_out.pPresentationTimings[i], sizeof item))
                        return VK_ERROR_OUT_OF_HOST_MEMORY;
                    if (item.timeDomain == VK_TIME_DOMAIN_CLOCK_MONOTONIC_KHR ||
                        item.timeDomain == VK_TIME_DOMAIN_CLOCK_MONOTONIC_RAW_KHR) {
                        int64_t bias;
                        if (item.timeDomain == VK_TIME_DOMAIN_CLOCK_MONOTONIC_RAW_KHR) {
                            if (!have_raw_bias) { raw_bias = vk_boottime_minus_mono_raw_ns(); have_raw_bias = true; }
                            bias = raw_bias;
                        } else {
                            if (!have_mono_bias) { mono_bias = tt_suspend_bias_ns(); have_mono_bias = true; }
                            bias = mono_bias;
                        }
                        item.timeDomain = VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR;
                        if (item.targetTime && !(saw_rel && item.targetTime < 10000000000ull))
                            item.targetTime = vk_ns_bias_to_qpc(item.targetTime, bias);
                        if (!tt_poke_copy(&props_out.pPresentationTimings[i], &item, sizeof item))
                            return VK_ERROR_OUT_OF_HOST_MEMORY;
                        if (item.pPresentStages) {
                            for (uint32_t j = 0; j < item.presentStageCount; j++) {
                                VkPresentStageTimeEXT st = {};
                                if (!tt_peek_copy(&st, &item.pPresentStages[j], sizeof st))
                                    return VK_ERROR_OUT_OF_HOST_MEMORY;
                                if (st.time) {
                                    st.time = vk_ns_bias_to_qpc(st.time, bias);
                                    if (!tt_poke_copy(&item.pPresentStages[j].time, &st.time, sizeof st.time))
                                        return VK_ERROR_OUT_OF_HOST_MEMORY;
                                }
                            }
                        }
                    }
                }
            }
        }
        return wsi_result("vkGetPastPresentationTimingEXT", res);
    }
    if (r->d && r->d->destroyed.load(std::memory_order_acquire)) return VK_ERROR_DEVICE_LOST;
    VkPastPresentationTimingPropertiesEXT pin = {};
    if (props) {
        if (!vk_can_write(props, sizeof *props) || !tt_peek_copy(&pin, props, sizeof pin))
            return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    if (!drain_nonblock(r.get())) return VK_ERROR_OUT_OF_DATE_KHR;
    uint32_t probe_n = 0;
    VkPastPresentationTimingEXT stack_snap[8];
    std::unique_ptr<VkPastPresentationTimingEXT[]> heap_snap;
    VkPastPresentationTimingEXT *dst_snap = nullptr;
    if (props && pin.pPresentationTimings && pin.presentationTimingCount > 0) {
        uint32_t avail_pre = 0;
        {
            tt::SysvScopedLock l(r->mu);
            if (r->lost) return VK_ERROR_OUT_OF_DATE_KHR;
            avail_pre = r->past_timings ? (uint32_t)r->past_timings->size() : 0u;
        }
        probe_n = pin.presentationTimingCount < avail_pre ? pin.presentationTimingCount : avail_pre;
        if (probe_n > 0) {
            size_t pbytes = 0;
            if (!tt::checked_mul((size_t)probe_n, sizeof(VkPastPresentationTimingEXT), &pbytes) ||
                !vk_can_write(pin.pPresentationTimings, pbytes))
                return VK_ERROR_OUT_OF_HOST_MEMORY;
            if (probe_n <= 8) {
                dst_snap = stack_snap;
            } else {
                heap_snap.reset(new (std::nothrow) VkPastPresentationTimingEXT[probe_n]);
                if (!heap_snap) return VK_ERROR_OUT_OF_HOST_MEMORY;
                dst_snap = heap_snap.get();
            }
            for (uint32_t i = 0; i < probe_n; i++) {
                if (!tt_peek_copy(&dst_snap[i], &pin.pPresentationTimings[i], sizeof dst_snap[i]))
                    return VK_ERROR_OUT_OF_HOST_MEMORY;
                if (dst_snap[i].pPresentStages && dst_snap[i].presentStageCount >= 1 &&
                    !vk_can_write(dst_snap[i].pPresentStages, sizeof(VkPresentStageTimeEXT)))
                    return VK_ERROR_OUT_OF_HOST_MEMORY;
            }
        }
    }
    bool lost = false;
    uint64_t tp_cnt = 0, td_cnt = 0;
    uint32_t avail = 0;
    bool incomplete = false;
    rtiming stack_taken[8];
    std::unique_ptr<rtiming[]> heap_taken;
    rtiming *taken = nullptr;
    uint32_t taken_n = 0;
    if (probe_n > 0) {
        if (probe_n <= 8) {
            taken = stack_taken;
        } else {
            size_t tbytes = 0;
            if (!tt::checked_mul((size_t)probe_n, sizeof(rtiming), &tbytes)) return VK_ERROR_OUT_OF_HOST_MEMORY;
            heap_taken.reset(new (std::nothrow) rtiming[probe_n]);
            if (!heap_taken) return VK_ERROR_OUT_OF_HOST_MEMORY;
            taken = heap_taken.get();
        }
    }
    {
        tt::SysvScopedLock l(r->mu);
        lost = r->lost;
        if (!lost) {
            tp_cnt = r->timing_props_counter;
            td_cnt = r->time_domains_counter;
            avail = r->past_timings ? (uint32_t)r->past_timings->size() : 0u;
            if (props && pin.pPresentationTimings) {
                uint32_t n = pin.presentationTimingCount < avail ? pin.presentationTimingCount : avail;
                if (n > probe_n) n = probe_n;
                incomplete = avail > n;
                for (uint32_t i = 0; i < n; i++) {
                    taken[taken_n++] = r->past_timings->front();
                    r->past_timings->pop_front();
                }
            }
        }
    }
    if (lost) return VK_ERROR_OUT_OF_DATE_KHR;
    r.reset();   /* release rswap_ref before guest writes (H13G-7) */
    if (!props) return VK_SUCCESS;
    if (!tt_poke_copy(&props->timingPropertiesCounter, &tp_cnt, sizeof tp_cnt) ||
        !tt_poke_copy(&props->timeDomainsCounter, &td_cnt, sizeof td_cnt))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (!pin.pPresentationTimings) {
        if (!tt_poke_copy(&props->presentationTimingCount, &avail, sizeof avail))
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        return VK_SUCCESS;
    }
    for (uint32_t i = 0; i < taken_n; i++) {
        const rtiming &t = taken[i];
        VkPastPresentationTimingEXT dst = dst_snap[i];
        dst.presentId = t.present_id;
        dst.targetTime = t.target_time;
        dst.timeDomain = VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR;
        dst.timeDomainId = t.time_domain_id ? t.time_domain_id : 1;
        dst.reportComplete = VK_TRUE;
        if (t.presented && t.actual_qpc != 0 && dst.pPresentStages && dst.presentStageCount >= 1) {
            VkPresentStageTimeEXT st = { t.stage, t.actual_qpc };
            if (!tt_poke_copy(dst.pPresentStages, &st, sizeof st))
                return VK_ERROR_OUT_OF_HOST_MEMORY;
            dst.presentStageCount = 1;
        } else {
            dst.presentStageCount = 0;
        }
        if (!tt_poke_copy(&pin.pPresentationTimings[i], &dst, sizeof dst))
            return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    uint32_t out_n = taken_n;
    if (!tt_poke_copy(&props->presentationTimingCount, &out_n, sizeof out_n))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    return incomplete ? VK_INCOMPLETE : VK_SUCCESS;
}
/* a device that may present into another process's window: dmabuf export and sync-fd import */
static void remote_device_extensions(VkPhysicalDevice pd, const VkDeviceCreateInfo *ci, std::vector<const char *> *exts)
{
    (void)ci;
    PFN_vkEnumerateDeviceExtensionProperties edep = __atomic_load_n(&tt_real_vkEnumerateDeviceExtensionProperties, __ATOMIC_ACQUIRE);
    uint32_t n = 0;
    if (!edep) return;
    VkResult erc;
    { vk_nosuspend ns; erc = edep(pd, NULL, &n, NULL); }
    if (erc != VK_SUCCESS || !n) return;
    size_t hbytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(VkExtensionProperties), &hbytes)) return;
    std::unique_ptr<VkExtensionProperties[]> have(new (std::nothrow) VkExtensionProperties[n]);
    if (!have) return;
    uint32_t cap = n;
    { vk_nosuspend ns; erc = edep(pd, NULL, &n, have.get()); }
    if (erc < 0) return;
    if (n > cap) n = cap;
    for (const char *want : remote_exts) {
        bool supported = false, enabled = false;
        for (uint32_t i = 0; i < n; i++) if (!strcmp(have[i].extensionName, want)) supported = true;
        for (const char *e : *exts) if (!strcmp(e, want)) enabled = true;
        if (supported && !enabled && tt::try_vec_grow(*exts, exts->size() + 1)) exts->push_back(want);
    }
}
static void remote_device_created(VkDevice dev, VkPhysicalDevice pd, const VkDeviceCreateInfo *ci, const std::vector<const char *> &exts)
{
    dev_rec *d = new (std::nothrow) dev_rec();
    if (!d) return;
    d->dev = dev; d->pd = pd;
    for (uint32_t i = 0; i < ci->queueCreateInfoCount; i++) {
        VkDeviceQueueCreateInfo f;
        if (!vk_read_val(&ci->pQueueCreateInfos[i], &f)) break;
        if (!f.flags && tt::try_vec_grow(d->families, d->families.size() + 1)) d->families.push_back({ f.queueFamilyIndex, f.queueCount });
    }
    bool all = true;   /* VK_KHR_image_format_list is core in 1.2: not needed by name */
    for (const char *want : remote_exts) {
        if (!strcmp(want, "VK_KHR_image_format_list")) continue;
        bool on = false;
        for (const char *e : exts) if (!strcmp(e, want)) on = true;
        all = all && on;
    }
    PFN_vkGetDeviceProcAddr real_gdpa = __atomic_load_n(&tt_real_vkGetDeviceProcAddr, __ATOMIC_ACQUIRE);
    if (real_gdpa) {
        vk_nosuspend ns;
        d->get_memory_fd = (PFN_vkGetMemoryFdKHR)real_gdpa(dev, "vkGetMemoryFdKHR");
        d->import_semaphore_fd = (PFN_vkImportSemaphoreFdKHR)real_gdpa(dev, "vkImportSemaphoreFdKHR");
        d->import_fence_fd = (PFN_vkImportFenceFdKHR)real_gdpa(dev, "vkImportFenceFdKHR");
        d->get_fence_fd = (PFN_vkGetFenceFdKHR)real_gdpa(dev, "vkGetFenceFdKHR");
        d->get_modifier = (PFN_vkGetImageDrmFormatModifierPropertiesEXT)real_gdpa(dev, "vkGetImageDrmFormatModifierPropertiesEXT");
        if (!(d->release = (PFN_vkReleaseSwapchainImagesKHR)real_gdpa(dev, "vkReleaseSwapchainImagesKHR")))
            d->release = (PFN_vkReleaseSwapchainImagesKHR)real_gdpa(dev, "vkReleaseSwapchainImagesEXT");
    }
    d->ok = all && d->get_memory_fd && d->import_semaphore_fd && d->import_fence_fd && d->get_modifier;
    /* explicit sync: the present fence must be exportable as a sync file */
    auto fp_core = __atomic_load_n(&tt_real_vkGetPhysicalDeviceExternalFenceProperties, __ATOMIC_ACQUIRE);
    auto fp_khr = __atomic_load_n(&tt_real_vkGetPhysicalDeviceExternalFencePropertiesKHR, __ATOMIC_ACQUIRE);
    auto fence_props = fp_core ? fp_core : fp_khr;
    if (d->ok && fence_props && d->get_fence_fd) {
        VkPhysicalDeviceExternalFenceInfo fi = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_FENCE_INFO, NULL, VK_EXTERNAL_FENCE_HANDLE_TYPE_SYNC_FD_BIT };
        VkExternalFenceProperties fp = { VK_STRUCTURE_TYPE_EXTERNAL_FENCE_PROPERTIES };
        { vk_nosuspend ns; fence_props(pd, &fi, &fp); }
        d->sync_fd = (fp.externalFenceFeatures & VK_EXTERNAL_FENCE_FEATURE_EXPORTABLE_BIT) != 0;
    }
    bool pushed = false;
    {
        tt::SysvScopedLock l(vk_lock);
        if (tt::try_vec_grow(devs, devs.size() + 1u)) {
            devs.push_back(d);
            pushed = true;
        }
    }
    if (!pushed) dev_unref(d);
}
/* a device's vkReleaseSwapchainImages, or that of any device on pd */
static PFN_vkReleaseSwapchainImagesKHR image_release_of(VkDevice dev, VkPhysicalDevice pd)
{
    tt::SysvScopedLock l(vk_lock);
    for (dev_rec *r : devs) if (r->release && (dev ? r->dev == dev : r->pd == pd)) return r->release;
    return NULL;
}
static void remote_device_destroyed(VkDevice dev)
{
    dev_rec *gone = NULL;
    std::vector<rswap *> gone_swaps;
    bool more_swaps = false;
    do {
        rswap *extra = NULL;
        gone_swaps.clear();
        more_swaps = false;
        {
            tt::SysvScopedLock l(vk_lock);
            if (!gone) {
                for (size_t i = 0; i < devs.size(); i++) {
                    if (devs[i]->dev == dev) {
                        gone = devs[i];
                        gone->destroyed.store(true, std::memory_order_release);
                        devs[i] = devs.back();
                        devs.pop_back();
                        break;
                    }
                }
            }
            for (size_t i = 0; i < rswaps.size(); ) {
                if (rswaps[i]->dev == dev) {
                    rswap *r = rswaps[i];
                    rswaps[i] = rswaps.back();
                    rswaps.pop_back();
                    if (tt::try_vec_grow(gone_swaps, gone_swaps.size() + 1u)) {
                        gone_swaps.push_back(r);
                    } else {
                        extra = r;
                        more_swaps = true;
                        break;
                    }
                } else {
                    i++;
                }
            }
            if (!gone_swaps.empty() || extra)
                __atomic_store_n(&nremote, (int)rswaps.size(), __ATOMIC_RELEASE);
        }
        for (rswap *r : gone_swaps) {
            rswap_retire(r);
            rswap_free(r, r->dev);
        }
        if (extra) {
            rswap_retire(extra);
            rswap_free(extra, extra->dev);
        }
    } while (more_swaps);
    dev_unref(gone);
}
static VKT_WINAPI void tt_vk_special_vkDestroyDevice(VkDevice dev, const VkAllocationCallbacks *a)
{
    (void)a;
    if (!dev) return;
    km_device_destroyed(dev);
    multiplanar_device_destroyed(dev);
    cpu_icd_device_destroyed(dev);
    ext_win32_device_destroyed(dev);
    wsi_device_destroyed(dev);
    remote_device_destroyed(dev);
#ifndef __x86_64__
    vk32_gpl_forget_device(dev);
    vk32_deferred_forget_device(dev);
    vk32_cb_forget_device(dev);
#endif
    /* Keep per-device dispatch table alive until remote_device_destroyed finishes rswap_free (H13G-1). */
    dev_dispatch_forget(dev);
    if (PFN_vkDestroyDevice fn = __atomic_load_n(&tt_real_vkDestroyDevice, __ATOMIC_ACQUIRE)) { vk_nosuspend ns; fn(dev, NULL); }
#ifndef __x86_64__
    /* Release freed host driver/LLVM 1 MiB sub-heaps back to the OS on 32-bit so repeated
     * device creation/destruction does not strand hundreds of MiB in glibc arenas. */
    malloc_trim(0);
#endif
}
/* Test hook (TITANIA_TEST_HOOKS=1, user32's TitaniaXpTest); a bit per check that held, -1 when it
 * cannot run.
 *   what 0: a presenter that gets the explicit-sync messages of a channel to `hwnd` wrong. The owner
 *           must answer every frame it cannot show and keep its compositor connection.
 *   what 1: the DRM syncobj helpers on their own, misuse included.
 *   what 2: knobs for the next vkCreateSwapchainKHR on another process's window, in `hwnd` as a
 *           number: the low byte = how many image allocations fail, 0x100 = the first modifier both
 *           sides take counts as the only scan-out one.
 *   what 3: what the last such vkCreateSwapchainKHR did: allocation attempts, modifiers << 8,
 *           scan-out ones << 16, 1 << 24 if the scan-out ones were refused, 1 << 25 if it worked,
 *           1 << 26 if with every modifier both sides take.
 *   what 4: the messages a swapchain gets from the owner (drain), wrong and late ones included.
 *   what 8: a swapchain whose owner is the test (LOCK-5); `hwnd` is a number: 0 makes it, 1 the calling thread
 *           acquires its one image (no time limit; the VkResult), 2 the owner gives the image back, 3 destroys it,
 *           4 the calls in it | the threads that poll << 8.
 *   what 5: a presenter that makes the owner of `hwnd` answer for ever and never reads: 1 if the
 *           owner gave the channel up, 0 if it kept queueing. */
int tt_xp_test(HWND hwnd, int what)
{
    if (what == 2) { test_fail_images = (int)((uintptr_t)hwnd & 0xFF); test_scan_first = ((uintptr_t)hwnd & 0x100) != 0; return 0; }
    if (what == 3) return (int)test_last_create;
    if (what == 4) {
        int sv[2], r = 0;
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) return -1;
        rswap *s = new (std::nothrow) rswap();
        if (!s) { close(sv[0]); close(sv[1]); return -1; }
        s->sock = sv[0]; s->w = 1; s->h = 1; s->sync = true;
        s->images.push_back({ VK_NULL_HANDLE, VK_NULL_HANDLE, false, 0, 5, 0 });   /* image 0: with the owner for present 5 */
        s->images.push_back({ VK_NULL_HANDLE, VK_NULL_HANDLE, false, 0, 0, 0 });
        rimage *im = s->images.data();
        auto say = [&](uint32_t op, uint32_t id, uint64_t point, size_t len = sizeof(tt_xp_msg)) {
            tt_xp_msg m = {}; m.op = op; m.id = id; m.point = point;
            return tt_xp_send(sv[1], &m, len, -1) && drain(s, 200);
        };
        /* explicit sync: an answer for an earlier present of the image (the owner bounced frame 4
         * late) must not free it while the compositor has it for present 5; nor one without a point */
        if (say(XP_RELEASE, 0, 4) && !im[0].free_ && im[0].point == 5) r |= 1;
        if (say(XP_RELEASE, 0, 0) && say(XP_RELEASE, 0, ~0ull) && !im[0].free_ && im[0].point == 5) r |= 2;
        if (say(XP_RELEASE, 9, 5) && say(XP_RELEASE, 0, 5, 12) && say(99, 0, 5) && !im[0].free_ && !im[1].free_) r |= 4;   /* no such image, half a message, no such message */
        if (say(XP_RELEASE, 0, 5) && im[0].free_ && im[0].point == 0) r |= 8;   /* the present it names */
        im[0].free_ = false; im[0].point = 6;   /* acquired and presented again */
        if (say(XP_RELEASE, 0, 5) && !im[0].free_ && im[0].point == 6) r |= 16;   /* the same answer twice */
        if (say(XP_SUBOPTIMAL, 0, 0) && s->suboptimal && !im[0].free_) r |= 32;
        /* a list of formats: one that claims more entries than it has, an empty one; what follows is still read */
        tt_xp_formats f = {}; f.op = XP_FORMATS; f.count = 500; f.f[0] = { 0x34325258, 0, 1 };
        bool sent = tt_xp_send(sv[1], &f, offsetof(tt_xp_formats, f) + sizeof f.f[0], -1);
        f.count = 0;
        sent = sent && tt_xp_send(sv[1], &f, offsetof(tt_xp_formats, f), -1);
        if (sent && say(XP_RELEASE, 0, 6) && im[0].free_) r |= 64;
        s->sync = false; im[1].free_ = false;   /* implicit sync: any release of the image, as before */
        if (say(XP_RELEASE, 1, 0) && im[1].free_ && !s->lost) r |= 128;
        /* a release for a point that is registered with the eventfd retires the registration: the
         * point is signalled on our own release timeline (the eventfd fires), and only then */
        int tdrm = sync_drm(), ev = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        uint32_t tl = tdrm >= 0 ? so_create(tdrm) : 0;
        uint64_t v = 0, p7 = 7, p8 = 8;
        if (tl && so_eventfd(tdrm, tl, 7, ev) && so_eventfd(tdrm, tl, 8, ev)) {
            s->sync = true; im[0].release = tl; im[0].free_ = false; im[0].point = 7; im[0].watched = 7;
            bool quiet = say(XP_RELEASE, 0, 6);
            if (quiet) {
                ssize_t er;
                do { er = read(ev, &v, sizeof v); } while (er < 0 && errno == EINTR);
                quiet = (er < 0 && so_wait(tdrm, &tl, &p7, 1, 0) == -1);   /* not for another present's answer */
            }
            bool fired = quiet && say(XP_RELEASE, 0, 7) && im[0].free_;
            int pr = fired ? tt_poll_fd_eintr(ev, POLLIN, 1000) : 0;
            if (fired && pr == 1 && so_wait(tdrm, &tl, &p7, 1, 0) == 0 && so_wait(tdrm, &tl, &p8, 1, 0) == -1) r |= 512;
            im[0].release = 0;
        } else r |= 512;   /* no render node, or a kernel without DRM_IOCTL_SYNCOBJ_EVENTFD: nothing is ever registered */
        so_destroy(tdrm, tl);
        if (ev >= 0) close(ev);
        close(sv[1]);   /* the owner is gone */
        if (!drain(s, 200) && s->lost) r |= 256;
        close(sv[0]);
        delete s;
        return r;
    }
    if (what == 5) {
        int sock = tt_xwin_channel(hwnd, NULL);
        if (sock < 0) return -1;
        tt_xp_msg m = {}; m.op = XP_PRESENT; m.id = 77; m.flags = 2;   /* no such image: an XP_RELEASE each */
        bool gone = false;
        for (int i = 0; i < 400000 && !gone; i++) gone = send(sock, &m, sizeof m, MSG_NOSIGNAL) < 0;   /* the owner reads; we never do */
        static char buf[sizeof(tt_xp_formats)];
        for (int i = 0; i < 400000 && !gone; i++) {   /* what it sent before it gave up, then the end */
            if (tt_poll_fd_eintr(sock, POLLIN, 3000) <= 0) break;
            gone = recv(sock, buf, sizeof buf, 0) <= 0;
        }
        close(sock);
        return gone;
    }
    if (what == 6) {
        /* what 6 (Topic 504):
         *   hwnd != NULL: live cross-process owner wire test (XP_PRESENT + XPP_FEEDBACK -> XP_RELEASE + XP_PRESENTED).
         *   hwnd == NULL: presenter-side rswap unit tests for XP_PRESENTED, vkWaitForPresentKHR/2KHR,
         *                 VK_EXT_present_timing, QPC conversion, queue sizing, multi-thread wait/drain, and channel loss. */
        if (hwnd) {
            int sock = tt_xwin_channel(hwnd, NULL);
            if (sock < 0) return -1;
            tt_xp_formats *f = (tt_xp_formats *)calloc(1, sizeof *f);
            if (!f) { close(sock); return -1; }
            int fd;
            ssize_t n = tt_xp_recv(sock, f, sizeof *f, &fd, 5000);
            if (fd >= 0) close(fd);
            bool ok = n >= (ssize_t)offsetof(tt_xp_formats, f) && f->op == XP_FORMATS;
            free(f);
            if (!ok) { close(sock); return -1; }
            int res = 0;
            /* Unregistered buffer with XPP_FEEDBACK: owner bounces via release_now and MUST send both XP_RELEASE and XP_PRESENTED */
            tt_xp_msg m = {};
            m.op = XP_PRESENT; m.id = 77; m.flags = (uint32_t)VK_PRESENT_MODE_FIFO_KHR | (uint32_t)XPP_FEEDBACK; m.modifier = 0x12345ull;
            if (tt_xp_send(sock, &m, sizeof m, -1)) {
                bool got_rel = false, got_pres = false;
                for (int i = 0; i < 8 && !(got_rel && got_pres); i++) {
                    union { tt_xp_msg msg; tt_xp_formats fmts; } u;
                    int rfd;
                    ssize_t k = tt_xp_recv(sock, &u, sizeof u, &rfd, 3000);
                    if (rfd >= 0) close(rfd);
                    if (k <= 0) break;
                    if (k == (ssize_t)sizeof u.msg && u.msg.op == XP_RELEASE && u.msg.id == 77) got_rel = true;
                    if (k == (ssize_t)sizeof u.msg && u.msg.op == XP_PRESENTED && u.msg.id == 77 && u.msg.modifier == 0x12345ull && u.msg.flags == 0 && u.msg.point == 0) got_pres = true;
                }
                if (got_rel && got_pres) res |= 1;
            }
            close(sock);
            return res;
        }
        int sv[2], r = 0;
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) return -1;
        rswap *s = new (std::nothrow) rswap();
        if (!s) { close(sv[0]); close(sv[1]); return -1; }
        s->sock = sv[0]; s->w = 1; s->h = 1;
        VkSwapchainKHR sc = (VkSwapchainKHR)(uintptr_t)s;
        s->shadow = sc;
        if (!tt::try_vec_grow(s->images, s->images.size() + 1u)) { delete s; close(sv[0]); close(sv[1]); return -1; }
        s->images.push_back({ VK_NULL_HANDLE, VK_NULL_HANDLE, false, 0, 0, 0 });
        bool pushed = false;
        {
            tt::SysvScopedLock l(vk_lock);
            if (tt::try_vec_grow(rswaps, rswaps.size() + 1u)) {
                rswaps.push_back(s);
                __atomic_store_n(&nremote, (int)rswaps.size(), __ATOMIC_RELEASE);
                pushed = true;
            }
        }
        if (!pushed) { delete s; close(sv[0]); close(sv[1]); return -1; }

        /* bit 0 (0x001): presentId == 0 succeeds immediately */
        if (tt_vk_special_vkWaitForPresentKHR(VK_NULL_HANDLE, sc, 0, 0) == VK_SUCCESS) r |= 0x001;

        /* bit 1 (0x002): vkWaitForPresentKHR non-blocking & timed VK_TIMEOUT */
        uint64_t t0 = clock_ns(CLOCK_MONOTONIC);
        VkResult wr0 = tt_vk_special_vkWaitForPresentKHR(VK_NULL_HANDLE, sc, 5, 0);
        VkResult wr1 = tt_vk_special_vkWaitForPresentKHR(VK_NULL_HANDLE, sc, 5, 15000000ull);
        uint64_t dt1 = clock_ns(CLOCK_MONOTONIC) - t0;
        if (wr0 == VK_TIMEOUT && wr1 == VK_TIMEOUT && dt1 >= 10000000ull) r |= 0x002;

        /* bit 2 (0x004): vkWaitForPresent2KHR VK_TIMEOUT */
        VkPresentWait2InfoKHR wi = { VK_STRUCTURE_TYPE_PRESENT_WAIT_2_INFO_KHR, NULL, 5, 15000000ull };
        if (tt_vk_special_vkWaitForPresent2KHR(VK_NULL_HANDLE, sc, &wi) == VK_TIMEOUT) r |= 0x004;

        /* bit 5a: fallback refreshDuration > 0 before any XP_PRESENTED */
        VkSwapchainTimingPropertiesEXT tp0 = { VK_STRUCTURE_TYPE_SWAPCHAIN_TIMING_PROPERTIES_EXT };
        uint64_t tpc0 = 0;
        bool tp_fallback_ok = tt_vk_special_vkGetSwapchainTimingPropertiesEXT(VK_NULL_HANDLE, sc, &tp0, &tpc0) == VK_SUCCESS &&
                              tp0.refreshDuration > 0 && tp0.refreshInterval == 0 && tpc0 == 1;

        /* bit 3 (0x008): async XP_PRESENTED wakes vkWaitForPresentKHR + monotonicity check */
        struct send_ctx { int fd; tt_xp_msg msg; int delay_ms; bool close_after; };
        auto sender_fn = [](void *arg) -> void * {
            send_ctx *c = (send_ctx *)arg;
            if (c->delay_ms > 0) { timespec ts = { c->delay_ms / 1000, (c->delay_ms % 1000) * 1000000L }; nanosleep(&ts, NULL); }
            if (c->msg.op) tt_xp_send(c->fd, &c->msg, sizeof c->msg, -1);
            if (c->close_after) close(c->fd);
            return NULL;
        };
        uint64_t mono_p5 = clock_ns(CLOCK_MONOTONIC);
        send_ctx c5 = { sv[1], {}, 10, false };
        c5.msg.op = XP_PRESENTED; c5.msg.id = 0; c5.msg.flags = 1; c5.msg.w = 8333333u; c5.msg.modifier = 5; c5.msg.point = mono_p5;
        pthread_t th;
        pthread_create(&th, NULL, sender_fn, &c5);
        VkResult wr_ok = tt_vk_special_vkWaitForPresentKHR(VK_NULL_HANDLE, sc, 5, 2000000000ull);
        pthread_join(th, NULL);
        /* late out-of-order XP_PRESENTED(3) must not regress completed_present_id */
        tt_xp_msg m3 = {}; m3.op = XP_PRESENTED; m3.id = 0; m3.flags = 1; m3.w = 8333333u; m3.modifier = 3; m3.point = mono_p5;
        tt_xp_send(sv[1], &m3, sizeof m3, -1);
        drain_nonblock(s);
        if (wr_ok == VK_SUCCESS && s->completed_present_id == 5 &&
            tt_vk_special_vkWaitForPresentKHR(VK_NULL_HANDLE, sc, 5, 0) == VK_SUCCESS) r |= 0x008;

        /* bit 4 (0x010): discarded frame (flags=0, point=0) still wakes vkWaitForPresent2KHR */
        send_ctx c7 = { sv[1], {}, 10, false };
        c7.msg.op = XP_PRESENTED; c7.msg.id = 0; c7.msg.flags = 0; c7.msg.w = 0; c7.msg.modifier = 7; c7.msg.point = 0;
        pthread_create(&th, NULL, sender_fn, &c7);
        wi.presentId = 7; wi.timeout = 2000000000ull;
        VkResult wr_disc = tt_vk_special_vkWaitForPresent2KHR(VK_NULL_HANDLE, sc, &wi);
        pthread_join(th, NULL);
        if (wr_disc == VK_SUCCESS && s->completed_present_id == 7) r |= 0x010;

        /* bit 5 (0x020): vkGetSwapchainTimingPropertiesEXT reports real refreshDuration & bumped counter */
        VkSwapchainTimingPropertiesEXT tp1 = { VK_STRUCTURE_TYPE_SWAPCHAIN_TIMING_PROPERTIES_EXT };
        uint64_t tpc1 = 0;
        if (tp_fallback_ok &&
            tt_vk_special_vkGetSwapchainTimingPropertiesEXT(VK_NULL_HANDLE, sc, &tp1, &tpc1) == VK_SUCCESS &&
            tp1.refreshDuration == 8333333ull && tp1.refreshInterval == 0 && tpc1 > tpc0) r |= 0x020;

        /* bit 6 (0x040): vkGetSwapchainTimeDomainPropertiesEXT reports QPC only + VK_INCOMPLETE */
        VkSwapchainTimeDomainPropertiesEXT tdp = { VK_STRUCTURE_TYPE_SWAPCHAIN_TIME_DOMAIN_PROPERTIES_EXT };
        uint64_t tdc = 0;
        VkResult td_r1 = tt_vk_special_vkGetSwapchainTimeDomainPropertiesEXT(VK_NULL_HANDLE, sc, &tdp, &tdc);
        VkTimeDomainKHR dom = VK_TIME_DOMAIN_DEVICE_KHR; uint64_t dom_id = 0;
        VkSwapchainTimeDomainPropertiesEXT tdp_short = { VK_STRUCTURE_TYPE_SWAPCHAIN_TIME_DOMAIN_PROPERTIES_EXT, NULL, 0, &dom, &dom_id };
        VkResult td_r2 = tt_vk_special_vkGetSwapchainTimeDomainPropertiesEXT(VK_NULL_HANDLE, sc, &tdp_short, NULL);
        VkSwapchainTimeDomainPropertiesEXT tdp_fill = { VK_STRUCTURE_TYPE_SWAPCHAIN_TIME_DOMAIN_PROPERTIES_EXT, NULL, 1, &dom, &dom_id };
        VkResult td_r3 = tt_vk_special_vkGetSwapchainTimeDomainPropertiesEXT(VK_NULL_HANDLE, sc, &tdp_fill, &tdc);
        if (td_r1 == VK_SUCCESS && tdp.timeDomainCount == 1 && tdc == 1 &&
            td_r2 == VK_INCOMPLETE &&
            td_r3 == VK_SUCCESS && tdp_fill.timeDomainCount == 1 &&
            dom == VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR && dom_id == 1) r |= 0x040;

        /* bit 7 (0x080): VK_EXT_present_timing queue, QPC conversion, targetTime matching, VK_INCOMPLETE */
        if (tt_vk_special_vkSetSwapchainPresentTimingQueueSizeEXT(VK_NULL_HANDLE, sc, 4) == VK_SUCCESS) {
            {
                tt::SysvScopedLock l(s->mu);
                if (vk_try_opt_deque_init(s->pending_timings) && tt::try_deque_push_n_ok(*s->pending_timings, 2)) {
                    s->pending_timings->push_back({ 20, 777000ull, VK_PRESENT_STAGE_IMAGE_FIRST_PIXEL_OUT_BIT_EXT, 1, true });
                    s->pending_timings->push_back({ 21, 888000ull, VK_PRESENT_STAGE_IMAGE_FIRST_PIXEL_OUT_BIT_EXT, 1, true });
                }
            }
            uint64_t mono_p20 = clock_ns(CLOCK_MONOTONIC);
            uint64_t expected_qpc = mono_to_qpc(mono_p20);
            tt_xp_msg mp20 = {}; mp20.op = XP_PRESENTED; mp20.flags = 1; mp20.w = 8333333u; mp20.modifier = 20; mp20.point = mono_p20;
            tt_xp_msg mp21 = {}; mp21.op = XP_PRESENTED; mp21.flags = 0; mp21.w = 0; mp21.modifier = 21; mp21.point = 0;
            tt_xp_send(sv[1], &mp20, sizeof mp20, -1);
            tt_xp_send(sv[1], &mp21, sizeof mp21, -1);

            VkPastPresentationTimingInfoEXT pti = { VK_STRUCTURE_TYPE_PAST_PRESENTATION_TIMING_INFO_EXT, NULL, 0, sc };
            VkPastPresentationTimingPropertiesEXT ptp_cnt = { VK_STRUCTURE_TYPE_PAST_PRESENTATION_TIMING_PROPERTIES_EXT };
            VkResult gr0 = tt_vk_special_vkGetPastPresentationTimingEXT(VK_NULL_HANDLE, &pti, &ptp_cnt);

            VkPresentStageTimeEXT st1 = {};
            VkPastPresentationTimingEXT item1 = { VK_STRUCTURE_TYPE_PAST_PRESENTATION_TIMING_EXT };
            item1.presentStageCount = 1; item1.pPresentStages = &st1;
            VkPastPresentationTimingPropertiesEXT ptp1 = { VK_STRUCTURE_TYPE_PAST_PRESENTATION_TIMING_PROPERTIES_EXT, NULL, 0, 0, 1, &item1 };
            VkResult gr1 = tt_vk_special_vkGetPastPresentationTimingEXT(VK_NULL_HANDLE, &pti, &ptp1);

            VkPresentStageTimeEXT st2 = {};
            VkPastPresentationTimingEXT item2 = { VK_STRUCTURE_TYPE_PAST_PRESENTATION_TIMING_EXT };
            item2.presentStageCount = 1; item2.pPresentStages = &st2;
            VkPastPresentationTimingPropertiesEXT ptp2 = { VK_STRUCTURE_TYPE_PAST_PRESENTATION_TIMING_PROPERTIES_EXT, NULL, 0, 0, 1, &item2 };
            VkResult gr2 = tt_vk_special_vkGetPastPresentationTimingEXT(VK_NULL_HANDLE, &pti, &ptp2);

            VkPastPresentationTimingPropertiesEXT ptp3 = { VK_STRUCTURE_TYPE_PAST_PRESENTATION_TIMING_PROPERTIES_EXT, NULL, 0, 0, 1, &item2 };
            VkResult gr3 = tt_vk_special_vkGetPastPresentationTimingEXT(VK_NULL_HANDLE, &pti, &ptp3);

            int64_t qpc_diff = (int64_t)st1.time - (int64_t)expected_qpc;
            if (qpc_diff < 0) qpc_diff = -qpc_diff;
            if (gr0 == VK_SUCCESS && ptp_cnt.presentationTimingCount == 2 &&
                gr1 == VK_INCOMPLETE && ptp1.presentationTimingCount == 1 &&
                item1.presentId == 20 && item1.targetTime == 777000ull &&
                item1.timeDomain == VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR && item1.timeDomainId == 1 &&
                item1.reportComplete == VK_TRUE && item1.presentStageCount == 1 &&
                st1.stage == VK_PRESENT_STAGE_IMAGE_FIRST_PIXEL_OUT_BIT_EXT && st1.time > 0 && qpc_diff <= 1000 &&
                gr2 == VK_SUCCESS && ptp2.presentationTimingCount == 1 &&
                item2.presentId == 21 && item2.targetTime == 888000ull &&
                item2.reportComplete == VK_TRUE && item2.presentStageCount == 0 &&
                gr3 == VK_SUCCESS && ptp3.presentationTimingCount == 0) r |= 0x080;
        }

        /* bit 8 (0x100): queue cap eviction + resize to 0 clears queue */
        if (tt_vk_special_vkSetSwapchainPresentTimingQueueSizeEXT(VK_NULL_HANDLE, sc, 2) == VK_SUCCESS) {
            uint64_t now_t = clock_ns(CLOCK_MONOTONIC);
            for (uint64_t pid = 30; pid <= 33; pid++) {
                tt_xp_msg mp = {}; mp.op = XP_PRESENTED; mp.flags = 1; mp.modifier = pid; mp.point = now_t + pid * 1000;
                tt_xp_send(sv[1], &mp, sizeof mp, -1);
            }
            VkPastPresentationTimingInfoEXT pti = { VK_STRUCTURE_TYPE_PAST_PRESENTATION_TIMING_INFO_EXT, NULL, 0, sc };
            VkPastPresentationTimingEXT items[2] = {};
            items[0].sType = VK_STRUCTURE_TYPE_PAST_PRESENTATION_TIMING_EXT;
            items[1].sType = VK_STRUCTURE_TYPE_PAST_PRESENTATION_TIMING_EXT;
            VkPastPresentationTimingPropertiesEXT ptp = { VK_STRUCTURE_TYPE_PAST_PRESENTATION_TIMING_PROPERTIES_EXT, NULL, 0, 0, 2, items };
            VkResult gr = tt_vk_special_vkGetPastPresentationTimingEXT(VK_NULL_HANDLE, &pti, &ptp);
            /* push one more, then shrink to 0 */
            tt_xp_msg mp34 = {}; mp34.op = XP_PRESENTED; mp34.flags = 1; mp34.modifier = 34; mp34.point = now_t + 34000;
            tt_xp_send(sv[1], &mp34, sizeof mp34, -1);
            drain_nonblock(s);
            VkResult zr = tt_vk_special_vkSetSwapchainPresentTimingQueueSizeEXT(VK_NULL_HANDLE, sc, 0);
            VkPastPresentationTimingPropertiesEXT ptpz = { VK_STRUCTURE_TYPE_PAST_PRESENTATION_TIMING_PROPERTIES_EXT };
            VkResult grz = tt_vk_special_vkGetPastPresentationTimingEXT(VK_NULL_HANDLE, &pti, &ptpz);
            if (gr == VK_SUCCESS && ptp.presentationTimingCount == 2 &&
                items[0].presentId == 32 && items[1].presentId == 33 &&
                zr == VK_SUCCESS && grz == VK_SUCCESS && ptpz.presentationTimingCount == 0) r |= 0x100;
        }

        /* bit 10 (0x400): concurrent multi-thread waiters + drain */
        {
            struct wait_ctx { VkSwapchainKHR sc; uint64_t pid; bool v2; VkResult res; };
            auto waiter_fn = [](void *arg) -> void * {
                wait_ctx *w = (wait_ctx *)arg;
                if (w->v2) {
                    VkPresentWait2InfoKHR wi2 = { VK_STRUCTURE_TYPE_PRESENT_WAIT_2_INFO_KHR, NULL, w->pid, 2000000000ull };
                    w->res = tt_vk_special_vkWaitForPresent2KHR(VK_NULL_HANDLE, w->sc, &wi2);
                } else {
                    w->res = tt_vk_special_vkWaitForPresentKHR(VK_NULL_HANDLE, w->sc, w->pid, 2000000000ull);
                }
                return NULL;
            };
            wait_ctx w1 = { sc, 40, false, VK_TIMEOUT }, w2 = { sc, 41, true, VK_TIMEOUT };
            pthread_t tw1, tw2;
            pthread_create(&tw1, NULL, waiter_fn, &w1);
            pthread_create(&tw2, NULL, waiter_fn, &w2);
            timespec ts = { 0, 10000000L }; nanosleep(&ts, NULL);
            tt_xp_msg mrel = {}; mrel.op = XP_RELEASE; mrel.id = 0;
            tt_xp_msg mp40 = {}; mp40.op = XP_PRESENTED; mp40.flags = 1; mp40.modifier = 40; mp40.point = clock_ns(CLOCK_MONOTONIC);
            tt_xp_msg mp41 = {}; mp41.op = XP_PRESENTED; mp41.flags = 1; mp41.modifier = 41; mp41.point = clock_ns(CLOCK_MONOTONIC);
            tt_xp_send(sv[1], &mrel, sizeof mrel, -1);
            tt_xp_send(sv[1], &mp40, sizeof mp40, -1);
            drain_nonblock(s);
            tt_xp_send(sv[1], &mp41, sizeof mp41, -1);
            pthread_join(tw1, NULL);
            pthread_join(tw2, NULL);
            /* stop_if_free must return immediately when an image is already free_ and socket is empty */
            uint64_t df0 = clock_ns(CLOCK_MONOTONIC);
            bool df_ok = drain(s, 200, true);
            uint64_t df_dt = clock_ns(CLOCK_MONOTONIC) - df0;
            if (w1.res == VK_SUCCESS && w2.res == VK_SUCCESS && s->images[0].free_ && df_ok && df_dt < 50000000ull) r |= 0x400;
        }

        /* bit 9 (0x200): channel loss wakes blocked vkWaitForPresentKHR -> VK_ERROR_SURFACE_LOST_KHR,
         *                and timing APIs return VK_ERROR_OUT_OF_DATE_KHR */
        send_ctx c_close = { sv[1], {}, 10, true };
        pthread_create(&th, NULL, sender_fn, &c_close);
        VkResult wr_lost = tt_vk_special_vkWaitForPresentKHR(VK_NULL_HANDLE, sc, 999, 2000000000ull);
        pthread_join(th, NULL);
        wi.presentId = 999; wi.timeout = 0;
        VkResult wr2_lost = tt_vk_special_vkWaitForPresent2KHR(VK_NULL_HANDLE, sc, &wi);
        VkPastPresentationTimingInfoEXT pti_lost = { VK_STRUCTURE_TYPE_PAST_PRESENTATION_TIMING_INFO_EXT, NULL, 0, sc };
        VkPastPresentationTimingPropertiesEXT ptp_lost = { VK_STRUCTURE_TYPE_PAST_PRESENTATION_TIMING_PROPERTIES_EXT };
        if (wr_lost == VK_ERROR_SURFACE_LOST_KHR && wr2_lost == VK_ERROR_SURFACE_LOST_KHR &&
            tt_vk_special_vkSetSwapchainPresentTimingQueueSizeEXT(VK_NULL_HANDLE, sc, 2) == VK_ERROR_OUT_OF_DATE_KHR &&
            tt_vk_special_vkGetSwapchainTimingPropertiesEXT(VK_NULL_HANDLE, sc, &tp1, NULL) == VK_ERROR_OUT_OF_DATE_KHR &&
            tt_vk_special_vkGetSwapchainTimeDomainPropertiesEXT(VK_NULL_HANDLE, sc, &tdp, NULL) == VK_ERROR_OUT_OF_DATE_KHR &&
            tt_vk_special_vkGetPastPresentationTimingEXT(VK_NULL_HANDLE, &pti_lost, &ptp_lost) == VK_ERROR_OUT_OF_DATE_KHR) r |= 0x200;

        {
            tt::SysvScopedLock l(vk_lock);
            for (size_t i = 0; i < rswaps.size(); i++) {
                if (rswaps[i] == s) { rswaps[i] = rswaps.back(); rswaps.pop_back(); break; }
            }
            __atomic_store_n(&nremote, (int)rswaps.size(), __ATOMIC_RELEASE);
        }
        close(sv[0]);
        delete s;
        return r;
    }
    if (what == 7) {
        /* Wave 846: concurrent vkDestroySwapchainKHR vs blocked vkWaitForPresentKHR/2KHR + double-destroy TOCTOU */
        struct wctx { VkSwapchainKHR sc; bool v2; VkResult res; };
        auto wfn = [](void *arg) -> void * {
            wctx *w = (wctx *)arg;
            if (w->v2) {
                VkPresentWait2InfoKHR wi = { VK_STRUCTURE_TYPE_PRESENT_WAIT_2_INFO_KHR, NULL, 100, 2000000000ull };
                w->res = tt_vk_special_vkWaitForPresent2KHR(VK_NULL_HANDLE, w->sc, &wi);
            } else {
                w->res = tt_vk_special_vkWaitForPresentKHR(VK_NULL_HANDLE, w->sc, 100, 2000000000ull);
            }
            return NULL;
        };
        auto dfn = [](void *arg) -> void * {
            tt_vk_special_vkDestroySwapchainKHR(VK_NULL_HANDLE, (VkSwapchainKHR)(uintptr_t)arg, NULL);
            return NULL;
        };
        for (int round = 0; round < 30; round++) {
            int sv[2];
            if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) return 0;
            rswap *s = new (std::nothrow) rswap();
            if (!s) { close(sv[0]); close(sv[1]); return 0; }
            s->sock = sv[0]; s->w = 1; s->h = 1;
            VkSwapchainKHR sc = (VkSwapchainKHR)(uintptr_t)s;
            s->shadow = sc;
            if (!tt::try_vec_grow(s->images, s->images.size() + 1u)) { delete s; close(sv[0]); close(sv[1]); return 0; }
            s->images.push_back({ VK_NULL_HANDLE, VK_NULL_HANDLE, false, 0, 0, 0 });
            bool pushed = false;
            {
                tt::SysvScopedLock l(vk_lock);
                if (tt::try_vec_grow(rswaps, rswaps.size() + 1u)) {
                    rswaps.push_back(s);
                    __atomic_store_n(&nremote, (int)rswaps.size(), __ATOMIC_RELEASE);
                    pushed = true;
                }
            }
            if (!pushed) { delete s; close(sv[0]); close(sv[1]); return 0; }
            wctx w1 = { sc, false, VK_TIMEOUT }, w2 = { sc, true, VK_TIMEOUT };
            pthread_t tw1, tw2, td2;
            pthread_create(&tw1, NULL, wfn, &w1);
            pthread_create(&tw2, NULL, wfn, &w2);
            /* wait until both waiters hold rswap_ref and have entered remote_wait_present */
            auto calls = [s] { tt::SysvScopedLock l(vk_lock); return s->users.tids.size(); };
            for (int spin = 0; spin < 2000 && calls() < 2; spin++) {
                timespec ts = { 0, 500000L }; nanosleep(&ts, NULL);
            }
            timespec ts = { 0, 1000000L }; nanosleep(&ts, NULL);
            /* race two vkDestroySwapchainKHR calls against the two blocked waiters */
            pthread_create(&td2, NULL, dfn, (void *)(uintptr_t)sc);
            tt_vk_special_vkDestroySwapchainKHR(VK_NULL_HANDLE, sc, NULL);
            pthread_join(td2, NULL);
            pthread_join(tw1, NULL);
            pthread_join(tw2, NULL);
            close(sv[1]);
            if (w1.res != VK_ERROR_SURFACE_LOST_KHR || w2.res != VK_ERROR_SURFACE_LOST_KHR || rswap_of(sc))
                return 0;
        }
        return 1;
    }
    if (what == 8) {
        static rswap *s;
        static int owner;
        VkSwapchainKHR sc = (VkSwapchainKHR)(uintptr_t)s;
        switch ((uintptr_t)hwnd) {
        case 0: {
            int sv[2];
            if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) return -1;
            s = new (std::nothrow) rswap();
            dev_rec *dr = new (std::nothrow) dev_rec();
            if (!s || !dr) { delete s; delete dr; s = nullptr; close(sv[0]); close(sv[1]); return -1; }
            s->shadow = (VkSwapchainKHR)(uintptr_t)s; s->sock = sv[0]; owner = sv[1];
            s->d = dev_ref(dr);
            if (!tt::try_vec_grow(s->images, s->images.size() + 1u)) { delete s; s = nullptr; close(sv[0]); close(sv[1]); return -1; }
            s->images.push_back({ VK_NULL_HANDLE, VK_NULL_HANDLE, false, 0, 0, 0 });
            {
                tt::SysvScopedLock l(vk_lock);
                if (!tt::try_vec_grow(rswaps, rswaps.size() + 1u)) {
                    l.unlock();
                    delete s; s = nullptr; close(sv[0]); close(sv[1]);
                    return -1;
                }
                rswaps.push_back(s); __atomic_store_n(&nremote, (int)rswaps.size(), __ATOMIC_RELEASE);
            }
            return 0;
        }
        case 1: { uint32_t idx = 9; VkResult res = tt_vk_special_vkAcquireNextImageKHR(VK_NULL_HANDLE, sc, UINT64_MAX, VK_NULL_HANDLE, VK_NULL_HANDLE, &idx); return res ? (int)res : (int)idx; }
        case 2: { tt_xp_msg m = {}; m.op = XP_RELEASE; return tt_xp_send(owner, &m, sizeof m, -1) ? 0 : -1; }
        case 3: tt_vk_special_vkDestroySwapchainKHR(VK_NULL_HANDLE, sc, NULL); close(owner); return 0;
        case 4: { int n; { tt::SysvScopedLock l(vk_lock); n = (int)s->users.tids.size(); } tt::SysvScopedLock l(s->mu); return n | (int)s->polling.tids.size() << 8; }
        case 5: { tt::SysvScopedLock l(s->mu); s->reading = true; return 0; }
        case 6: { tt::SysvScopedLock l(s->mu); s->reading = false; s->wake_cv_locked(); return 0; }
        }
        return -1;
    }
    if (what == 10) {
        /* H13G-1: verify tt_vk_special_vkDestroyDevice calls dev's own vkDestroyFence during
         * remote_device_destroyed (rswap_free) before dev_dispatch_forget erases dev's ICD table. */
        VkDevice dev = (VkDevice)(uintptr_t)hwnd;
        if (!dev) return -1;
        int df_idx = -1;
        for (int i = 0; i < TT_VK_NFUNCS; i++)
            if (!strcmp(tt_vk_funcs[i].name, "vkDestroyFence")) { df_idx = i; break; }
        if (df_idx < 0 || !disp_of(df_idx)) return -1;
        PFN_vkCreateFence cf = __atomic_load_n(&tt_real_vkCreateFence, __ATOMIC_ACQUIRE);
        VkFence f = VK_NULL_HANDLE;
        VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO };
        if (!cf || cf(dev, &fci, NULL, &f) != VK_SUCCESS || !f) return -1;
        static int dummy_key;
        static bool sentinel_hit;
        sentinel_hit = false;
        auto sentinel_fn = [](VkDevice, VkFence, const VkAllocationCallbacks *) { sentinel_hit = true; };
        void *prev_real = NULL;
        uint8_t prev_state = DEV_INIT;
        rswap *rs = new (std::nothrow) rswap();
        if (!rs) return -1;
        bool pushed = false;
        {
            tt::SysvScopedLock l(vk_lock);
            auto *v = dev_fns();
            if (tt::try_vec_grow(*v, v->size() + 1u) && tt::try_vec_grow(rswaps, rswaps.size() + 1u)) {
                prev_real = __atomic_load_n(tt_vk_funcs[df_idx].real, __ATOMIC_ACQUIRE);
                prev_state = dev_state[df_idx];
                v->push_back({ &dummy_key, df_idx, (void *)(PFN_vkDestroyFence)sentinel_fn });
                dev_state[df_idx] = DEV_MULTI_DISP;
                vk_store_real_locked(df_idx, disp_of(df_idx));
                rs->dev = dev; rs->fence = f;
                rswaps.push_back(rs);
                __atomic_store_n(&nremote, (int)rswaps.size(), __ATOMIC_RELEASE);
                pushed = true;
            }
        }
        if (!pushed) { delete rs; return -1; }
        tt_vk_special_vkDestroyDevice(dev, NULL);
        {
            tt::SysvScopedLock l(vk_lock);
            auto *v = dev_fns();
            v->erase(std::remove_if(v->begin(), v->end(), [](const dev_fn_entry &e) { return e.key == &dummy_key; }), v->end());
            dev_state[df_idx] = prev_state;
            vk_store_real_locked(df_idx, prev_real);
        }
        return sentinel_hit ? 0 : 1;
    }
    if (what == 11) {
        /* H13G-7 (+ H13G-5 wsi_in_present invariant): verify remote swapchain entrypoints reject
         * bad guest pointers without faulting/leaking rswap_ref or FDs, and rswap_retire does not deadlock. */
        void *bad = (void *)hwnd;
        if (!bad) return -1;
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) return -1;
        rswap *s = new (std::nothrow) rswap();
        dev_rec *dr = new (std::nothrow) dev_rec();
        if (!s || !dr) { delete s; delete dr; close(sv[0]); close(sv[1]); return -1; }
        VkSwapchainKHR sc = (VkSwapchainKHR)(uintptr_t)s;
        s->shadow = sc; s->sock = sv[0]; s->w = 1; s->h = 1;
        s->d = dev_ref(dr);
        if (!tt::try_vec_grow(s->images, s->images.size() + 2u)) { delete s; close(sv[0]); close(sv[1]); return -1; }
        s->images.push_back({ VK_NULL_HANDLE, VK_NULL_HANDLE, true, 0, 0, 0 });
        s->images.push_back({ VK_NULL_HANDLE, VK_NULL_HANDLE, true, 0, 0, 0 });
        bool pushed = false;
        {
            tt::SysvScopedLock l(vk_lock);
            if (tt::try_vec_grow(rswaps, rswaps.size() + 1u)) {
                rswaps.push_back(s);
                __atomic_store_n(&nremote, (int)rswaps.size(), __ATOMIC_RELEASE);
                pushed = true;
            }
        }
        if (!pushed) { delete s; close(sv[0]); close(sv[1]); return -1; }

        int res = 0;
        if (tt_vk_special_vkGetSwapchainImagesKHR(VK_NULL_HANDLE, sc, (uint32_t *)bad, NULL) == VK_ERROR_OUT_OF_HOST_MEMORY) res |= 0x001;
        uint32_t cnt = 2;
        if (tt_vk_special_vkGetSwapchainImagesKHR(VK_NULL_HANDLE, sc, &cnt, (VkImage *)bad) == VK_ERROR_OUT_OF_HOST_MEMORY) res |= 0x002;
        if (tt_vk_special_vkAcquireNextImageKHR(VK_NULL_HANDLE, sc, 0, VK_NULL_HANDLE, VK_NULL_HANDLE, (uint32_t *)bad) == VK_ERROR_OUT_OF_HOST_MEMORY) res |= 0x004;
        VkAcquireNextImageInfoKHR ai = { VK_STRUCTURE_TYPE_ACQUIRE_NEXT_IMAGE_INFO_KHR, NULL, sc, 0, VK_NULL_HANDLE, VK_NULL_HANDLE, 1 };
        if (tt_vk_special_vkAcquireNextImage2KHR(VK_NULL_HANDLE, &ai, (uint32_t *)bad) == VK_ERROR_OUT_OF_HOST_MEMORY) res |= 0x008;
        if (tt_vk_special_vkWaitForPresent2KHR(VK_NULL_HANDLE, sc, (const VkPresentWait2InfoKHR *)bad) == VK_ERROR_OUT_OF_HOST_MEMORY) res |= 0x010;

        uint32_t img0 = 0;
        VkPresentInfoKHR pi1 = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, bad, 0, NULL, 1, &sc, &img0, NULL };
        VkPresentInfoKHR pi2 = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, 1, (const VkSemaphore *)bad, 1, &sc, &img0, NULL };
        VkPresentInfoKHR pi3 = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, 0, NULL, 1, &sc, &img0, (VkResult *)bad };
        if (remote_queue_present(VK_NULL_HANDLE, &pi1) == VK_ERROR_OUT_OF_HOST_MEMORY &&
            remote_queue_present(VK_NULL_HANDLE, &pi2) == VK_ERROR_OUT_OF_HOST_MEMORY &&
            remote_queue_present(VK_NULL_HANDLE, &pi3) == VK_ERROR_OUT_OF_HOST_MEMORY) res |= 0x020;

        VkPresentIdKHR pid1 = { VK_STRUCTURE_TYPE_PRESENT_ID_KHR, NULL, 1, (const uint64_t *)bad };
        VkPresentId2KHR pid2 = { VK_STRUCTURE_TYPE_PRESENT_ID_2_KHR, NULL, 1, (const uint64_t *)bad };
        VkPresentTimingsInfoEXT pti = { VK_STRUCTURE_TYPE_PRESENT_TIMINGS_INFO_EXT, NULL, 1, (const VkPresentTimingInfoEXT *)bad };
        VkSwapchainPresentModeInfoKHR pm = { VK_STRUCTURE_TYPE_SWAPCHAIN_PRESENT_MODE_INFO_KHR, NULL, 1, (const VkPresentModeKHR *)bad };
        VkSwapchainPresentFenceInfoKHR pf = { VK_STRUCTURE_TYPE_SWAPCHAIN_PRESENT_FENCE_INFO_KHR, NULL, 1, (const VkFence *)bad };
        VkPresentInfoKHR pn = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, 0, NULL, 1, &sc, &img0, NULL };
        bool b6 = true;
        const void *bad_nodes[5] = { &pid1, &pid2, &pti, &pm, &pf };
        for (int k = 0; k < 5; k++) {
            pn.pNext = bad_nodes[k];
            if (remote_queue_present(VK_NULL_HANDLE, &pn) != VK_ERROR_OUT_OF_HOST_MEMORY) b6 = false;
        }
        if (b6) res |= 0x040;

        present_chain ch1, ch2;
        std::vector<uint32_t> pos = { 0 };
        if (!slice_present_chain(bad, pos, &ch1) && !slice_present_chain(&pid1, pos, &ch2)) res |= 0x080;

        /* R1 pin: mixed remote + local present must drop rswap_ref BEFORE local_queue_present runs */
        {
            static rswap *chk_s;
            static bool local_called, idle_in_local;
            chk_s = s; local_called = false; idle_in_local = false;
            auto stub_submit = [](VkQueue, uint32_t, const VkSubmitInfo *, VkFence) -> VkResult { return VK_SUCCESS; };
            auto stub_wait = [](VkDevice, uint32_t, const VkFence *, VkBool32, uint64_t) -> VkResult { return VK_SUCCESS; };
            auto stub_reset = [](VkDevice, uint32_t, const VkFence *) -> VkResult { return VK_SUCCESS; };
            auto stub_present = [](VkQueue, const VkPresentInfoKHR *p) -> VkResult {
                local_called = true;
                { tt::SysvScopedLock l(vk_lock); idle_in_local = chk_s->users.idle(); }
                if (p && p->pResults && p->swapchainCount) p->pResults[0] = VK_SUCCESS;
                return VK_SUCCESS;
            };
            PFN_vkQueueSubmit orig_sub = __atomic_exchange_n(&tt_real_vkQueueSubmit, (PFN_vkQueueSubmit)stub_submit, __ATOMIC_ACQ_REL);
            PFN_vkWaitForFences orig_wait = __atomic_exchange_n(&tt_real_vkWaitForFences, (PFN_vkWaitForFences)stub_wait, __ATOMIC_ACQ_REL);
            PFN_vkResetFences orig_rst = __atomic_exchange_n(&tt_real_vkResetFences, (PFN_vkResetFences)stub_reset, __ATOMIC_ACQ_REL);
            PFN_vkQueuePresentKHR orig_pres = __atomic_exchange_n(&tt_real_vkQueuePresentKHR, (PFN_vkQueuePresentKHR)stub_present, __ATOMIC_ACQ_REL);
            VkSwapchainKHR mixed_scs[2] = { sc, (VkSwapchainKHR)(uintptr_t)0x5555 };
            uint32_t mixed_idx[2] = { 0, 0 };
            VkResult mixed_res[2] = { VK_ERROR_UNKNOWN, VK_ERROR_UNKNOWN };
            VkPresentInfoKHR pi_mix = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, 0, NULL, 2, mixed_scs, mixed_idx, mixed_res };
            VkResult mr = remote_queue_present(VK_NULL_HANDLE, &pi_mix);
            /* H19B-3: also exercise >4 swapchains & >8 wait semaphores heap guest_array paths */
            VkSwapchainKHR big_scs[6] = { sc, (VkSwapchainKHR)(uintptr_t)0x5555, (VkSwapchainKHR)(uintptr_t)0x5556,
                                          (VkSwapchainKHR)(uintptr_t)0x5557, (VkSwapchainKHR)(uintptr_t)0x5558, (VkSwapchainKHR)(uintptr_t)0x5559 };
            uint32_t big_idx[6] = { 0, 0, 0, 0, 0, 0 };
            VkResult big_res[6] = { VK_ERROR_UNKNOWN, VK_ERROR_UNKNOWN, VK_ERROR_UNKNOWN, VK_ERROR_UNKNOWN, VK_ERROR_UNKNOWN, VK_ERROR_UNKNOWN };
            VkSemaphore big_waits[12] = {};
            VkPresentInfoKHR pi_big = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, 12, big_waits, 6, big_scs, big_idx, big_res };
            VkResult br = remote_queue_present(VK_NULL_HANDLE, &pi_big);
            __atomic_store_n(&tt_real_vkQueuePresentKHR, orig_pres, __ATOMIC_RELEASE);
            __atomic_store_n(&tt_real_vkResetFences, orig_rst, __ATOMIC_RELEASE);
            __atomic_store_n(&tt_real_vkWaitForFences, orig_wait, __ATOMIC_RELEASE);
            __atomic_store_n(&tt_real_vkQueueSubmit, orig_sub, __ATOMIC_RELEASE);
            tt_xp_msg got = {}; int rfd = -1;
            ssize_t rn = tt_xp_recv(sv[1], &got, sizeof got, &rfd, 200);
            if (rfd >= 0) close(rfd);
            tt_xp_msg got2 = {}; int rfd2 = -1;
            ssize_t rn2 = tt_xp_recv(sv[1], &got2, sizeof got2, &rfd2, 200);
            if (rfd2 >= 0) close(rfd2);
            if (mr == VK_SUCCESS && mixed_res[0] == VK_SUCCESS && mixed_res[1] == VK_SUCCESS &&
                br == VK_SUCCESS && big_res[0] == VK_SUCCESS &&
                big_res[1] == VK_SUCCESS && big_res[2] == VK_SUCCESS &&
                big_res[3] == VK_SUCCESS && big_res[4] == VK_SUCCESS && big_res[5] == VK_SUCCESS &&
                local_called && idle_in_local &&
                rn == (ssize_t)sizeof got && got.op == XP_PRESENT &&
                rn2 == (ssize_t)sizeof got2 && got2.op == XP_PRESENT)
                res |= 0x400;
        }

        bool idle = false;
        { tt::SysvScopedLock l(vk_lock); idle = s->users.idle(); }
        tt_vk_special_vkDestroySwapchainKHR(VK_NULL_HANDLE, sc, NULL);
        close(sv[1]);
        if (idle) res |= 0x100;
        if ((__atomic_load_n(&wsi_in_present, __ATOMIC_ACQUIRE) & 0x7FFFFFFFu) == 0 && wsi_self_in_present == 0) res |= 0x200;
        return res;
    }
    if (what == 12) {
        /* H14A-3 (CLOCK_MONOTONIC_RAW_KHR -> QPC + raw-clock present timing), H14A-12 (wsi_unseen_present pResults),
         * H14A-4 (multi-GPU LUID wire), H14A-6 (wayland_clipboard dnd_dropped find_offer). */
        extern int tt_kmt_h14a_test(void);
        extern int tt_wl_h14a_clip_test(void);
        int bits = 0;
        static int mock_td_mode = 0;
        static uint64_t mock_present_target = 0;
        static VkResult mock_wait_res = VK_SUCCESS;
        auto mock_td = +[](VkDevice, VkSwapchainKHR, VkSwapchainTimeDomainPropertiesEXT *p, uint64_t *cnt) -> VkResult {
            if (cnt) *cnt = 1;
            if (mock_td_mode == 0) {
                if (!p->pTimeDomains && !p->pTimeDomainIds) { p->timeDomainCount = 1; return VK_SUCCESS; }
                p->timeDomainCount = 1;
                if (p->pTimeDomains) p->pTimeDomains[0] = VK_TIME_DOMAIN_CLOCK_MONOTONIC_RAW_KHR;
                if (p->pTimeDomainIds) p->pTimeDomainIds[0] = 0x1234ull;
                return VK_SUCCESS;
            }
            if (!p->pTimeDomains && !p->pTimeDomainIds) { p->timeDomainCount = 2; return VK_SUCCESS; }
            p->timeDomainCount = 2;
            if (p->pTimeDomains) {
                p->pTimeDomains[0] = VK_TIME_DOMAIN_CLOCK_MONOTONIC_KHR;
                p->pTimeDomains[1] = VK_TIME_DOMAIN_CLOCK_MONOTONIC_RAW_KHR;
            }
            if (p->pTimeDomainIds) { p->pTimeDomainIds[0] = 0x5678ull; p->pTimeDomainIds[1] = 0x9ABCull; }
            return VK_SUCCESS;
        };
        auto mock_pres = +[](VkQueue, const VkPresentInfoKHR *pi) -> VkResult {
            for (const VkBaseInStructure *x = (const VkBaseInStructure *)pi->pNext; x; x = x->pNext) {
                if (x->sType == VK_STRUCTURE_TYPE_PRESENT_TIMINGS_INFO_EXT) {
                    const auto *pti = (const VkPresentTimingsInfoEXT *)x;
                    if (pti->swapchainCount && pti->pTimingInfos) mock_present_target = pti->pTimingInfos[0].targetTime;
                }
            }
            return VK_SUCCESS;
        };
        auto mock_wait = +[](VkQueue) -> VkResult { return mock_wait_res; };
        auto mock_submit = +[](VkQueue, uint32_t, const VkSubmitInfo *, VkFence) -> VkResult { return VK_SUCCESS; };

        VkDevice fake_dev = (VkDevice)(uintptr_t)0x14A001;
        VkSwapchainKHR fake_sc = (VkSwapchainKHR)(uintptr_t)0x14A002;
        int slot_i = -1;
        {
            tt::SysvScopedLock l(wsi_lock);
            for (size_t k = 0; k < wsi_chains.size(); k++)
                if (!wsi_chains[k].sc) { wsi_chains[k] = {}; wsi_chains[k].sc = fake_sc; wsi_chains[k].dev = fake_dev; slot_i = (int)k; break; }
            if (slot_i < 0 && tt::try_deque_push_ok(wsi_chains)) {
                wsi_chains.emplace_back();
                slot_i = (int)wsi_chains.size() - 1;
                wsi_chains[(size_t)slot_i].sc = fake_sc;
                wsi_chains[(size_t)slot_i].dev = fake_dev;
            }
            __atomic_add_fetch(&wsi_chains_gen, 1, __ATOMIC_RELEASE);
        }
        if (slot_i >= 0) {
            auto saved_td = __atomic_exchange_n(&tt_real_vkGetSwapchainTimeDomainPropertiesEXT, mock_td, __ATOMIC_ACQ_REL);
            /* H14A-3a: CLOCK_MONOTONIC_RAW_KHR-only compositor -> QPC + qpc_dom_is_raw + raw-clock translation */
            mock_td_mode = 0;
            VkTimeDomainKHR doms[4] = {};
            uint64_t ids[4] = {};
            VkSwapchainTimeDomainPropertiesEXT props = { VK_STRUCTURE_TYPE_SWAPCHAIN_TIME_DOMAIN_PROPERTIES_EXT, NULL, 4, doms, ids };
            uint64_t cnt = 0;
            VkResult tr = wsi_swapchain_time_domains(fake_dev, fake_sc, &props, &cnt);
            if (tr == VK_SUCCESS && props.timeDomainCount == 1 && doms[0] == VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR && ids[0] == 0x1234ull) {
                uint64_t now_qpc = tt_qpc_100ns();
                struct timespec raw_ts = {};
                clock_gettime(CLOCK_MONOTONIC_RAW, &raw_ts);
                uint64_t raw_ns = (uint64_t)raw_ts.tv_sec * 1000000000ull + (uint64_t)raw_ts.tv_nsec;
                uint64_t tgt_qpc = now_qpc + 100000ull; /* +10 ms */
                VkPresentTimingInfoEXT ti = { VK_STRUCTURE_TYPE_PRESENT_TIMING_INFO_EXT, NULL, 0, tgt_qpc, 0x1234ull, 0 };
                VkPresentTimingsInfoEXT pti = { VK_STRUCTURE_TYPE_PRESENT_TIMINGS_INFO_EXT, NULL, 1, &ti };
                uint32_t img = 0;
                VkPresentInfoKHR pi = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, &pti, 0, NULL, 1, &fake_sc, &img, NULL };
                bool called = false;
                mock_present_target = 0;
                VkResult pr = local_queue_present_timed(mock_pres, VK_NULL_HANDLE, pi, &pti, 0, &called);
                int64_t diff = (int64_t)mock_present_target - (int64_t)(raw_ns + 10000000ull);
                if (pr == VK_SUCCESS && called && wsi_ext_cache.qpc_dom_is_raw && diff > -50000000LL && diff < 50000000LL)
                    bits |= 0x01;
            }
            /* H14A-3b: both CLOCK_MONOTONIC_KHR and CLOCK_MONOTONIC_RAW_KHR -> single QPC, qpc_dom_is_raw == false */
            mock_td_mode = 1;
            props = { VK_STRUCTURE_TYPE_SWAPCHAIN_TIME_DOMAIN_PROPERTIES_EXT, NULL, 4, doms, ids };
            tr = wsi_swapchain_time_domains(fake_dev, fake_sc, &props, &cnt);
            if (tr == VK_SUCCESS && props.timeDomainCount == 1 && doms[0] == VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR && ids[0] == 0x5678ull &&
                wsi_cache_of(fake_sc) && !wsi_ext_cache.qpc_dom_is_raw)
                bits |= 0x02;
            __atomic_store_n(&tt_real_vkGetSwapchainTimeDomainPropertiesEXT, saved_td, __ATOMIC_RELEASE);

            /* H14A-12: wsi_unseen_present pResults[0] reflects failure, never stale VK_SUCCESS */
            auto saved_wait = __atomic_exchange_n(&tt_real_vkQueueWaitIdle, mock_wait, __ATOMIC_ACQ_REL);
            auto saved_sub = __atomic_exchange_n(&tt_real_vkQueueSubmit, mock_submit, __ATOMIC_ACQ_REL);
            uint32_t img = 0;
            VkResult out_r = VK_SUCCESS;
            VkPresentInfoKHR pi = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, 0, NULL, 1, &fake_sc, &img, &out_r };
            mock_wait_res = VK_ERROR_DEVICE_LOST;
            VkResult ur1 = wsi_unseen_present(VK_NULL_HANDLE, &pi);
            if (ur1 == VK_ERROR_DEVICE_LOST && out_r == VK_ERROR_DEVICE_LOST) bits |= 0x04;
            out_r = VK_SUCCESS;
            mock_wait_res = VK_SUCCESS;
            VkResult ur2 = wsi_unseen_present(VK_NULL_HANDLE, &pi);
            if (ur2 == VK_ERROR_SURFACE_LOST_KHR && out_r == VK_ERROR_SURFACE_LOST_KHR) bits |= 0x08;
            __atomic_store_n(&tt_real_vkQueueWaitIdle, saved_wait, __ATOMIC_RELEASE);
            __atomic_store_n(&tt_real_vkQueueSubmit, saved_sub, __ATOMIC_RELEASE);

            {
                tt::SysvScopedLock l(wsi_lock);
                wsi_chains[slot_i] = {};
                __atomic_add_fetch(&wsi_chains_gen, 1, __ATOMIC_RELEASE);
            }
        }
        if (tt_kmt_h14a_test()) bits |= 0x10;
        if (tt_wl_h14a_clip_test()) bits |= 0x20;
        /* R1 #1 regression: rswap_rollback_poke_fail destroys shadow swapchain when removed and skips when already removed */
        {
            static int mock_dsc_calls = 0;
            static VkSwapchainKHR mock_dsc_sc = VK_NULL_HANDLE;
            mock_dsc_calls = 0; mock_dsc_sc = VK_NULL_HANDLE;
            auto mock_dsc = +[](VkDevice, VkSwapchainKHR s, const VkAllocationCallbacks *) { mock_dsc_calls++; mock_dsc_sc = s; };
            auto saved_dsc = __atomic_exchange_n(&tt_real_vkDestroySwapchainKHR, mock_dsc, __ATOMIC_ACQ_REL);
            rswap *r1 = new (std::nothrow) rswap();
            rswap *r2 = new (std::nothrow) rswap();
            if (r1 && r2) {
                VkSwapchainKHR sh1 = (VkSwapchainKHR)(uintptr_t)0x14A111;
                VkSwapchainKHR sh2 = (VkSwapchainKHR)(uintptr_t)0x14A222;
                r1->dev = fake_dev; r1->shadow = sh1; r1->sock = -1;
                r2->dev = fake_dev; r2->shadow = sh2; r2->sock = -1;
                bool pushed = false;
                {
                    tt::SysvScopedLock l(vk_lock);
                    if (tt::try_vec_grow(rswaps, rswaps.size() + 1u)) {
                        rswaps.push_back(r1);
                        __atomic_store_n(&nremote, (int)rswaps.size(), __ATOMIC_RELEASE);
                        pushed = true;
                    }
                }
                if (pushed) {
                    rswap_rollback_poke_fail(r1, fake_dev, sh1);   /* in rswaps: must destroy sh1 and free r1 */
                    bool ok1 = (mock_dsc_calls == 1 && mock_dsc_sc == sh1);
                    rswap_rollback_poke_fail(r2, fake_dev, sh2);   /* not in rswaps: must NOT destroy sh2 or free r2 */
                    bool ok2 = (mock_dsc_calls == 1);
                    delete r2;
                    if (ok1 && ok2) bits |= 0x40;
                } else {
                    delete r1; delete r2;
                }
            } else {
                delete r1; delete r2;
            }
            __atomic_store_n(&tt_real_vkDestroySwapchainKHR, saved_dsc, __ATOMIC_RELEASE);
        }
        return bits;
    }
    if (what == 13) {
        /* H14A-7/8/9 Wayland deterministic checks on a live toplevel HWND. */
        extern int tt_wl_h14a_surf_test(HWND);
        extern int tt_wl_h14a_foreign_test(HWND);
        extern int tt_wl_h14a_popup_test(HWND);
        int bits = tt_wl_h14a_surf_test(hwnd) & 0x07;
        bits |= (tt_wl_h14a_foreign_test(hwnd) & 0x03) << 3;
        bits |= (tt_wl_h14a_popup_test(hwnd) & 0x01) << 5;
        return bits;
    }
    if (what == 14) {
        /* H15A-6 vkCreateInstance tt_poke_copy rollback dispatch reset, H15A-8 d3dkmt no double close,
         * and H15A-4 calibrated_timestamps post-snapshot info TOCTOU & PROT_NONE unmap (n=20 heap path). */
        extern int tt_kmt_h14a_test(void);
        int bits = 0;
        {
            tt::SysvScopedLock l(vk_lock);
            if (live_instances()->empty() &&
                __atomic_load_n(&tt_real_vkEnumeratePhysicalDevices, __ATOMIC_ACQUIRE) == NULL)
                bits |= 0x01;
        }
        errno = 0;
        if (tt_kmt_h14a_test() == 1 && errno == 0) bits |= 0x02;
        if (hwnd) {
            /* H15A-4 deterministic TOCTOU + unmap-before-post-loop test (n=20 > 16 heap path).
             * Caller passes an 8192-byte guest RW allocation in hwnd: page 0 = info[20], page 1 = out_ts[20] + max_dev. */
            char *pg = (char *)hwnd;
            auto *info = (VkCalibratedTimestampInfoKHR *)pg;
            auto *out_ts = (uint64_t *)(pg + 4096);
            auto *max_dev = (uint64_t *)(pg + 4096 + 20 * sizeof(uint64_t));
            for (int i = 0; i < 20; i++) {
                info[i].sType = VK_STRUCTURE_TYPE_CALIBRATED_TIMESTAMP_INFO_KHR;
                info[i].pNext = NULL;
                info[i].timeDomain = (i & 1) ? VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR : VK_TIME_DOMAIN_DEVICE_KHR;
            }
            static VkCalibratedTimestampInfoKHR *s_info_page;
            static uint64_t s_mock_mono;
            static bool s_host_ok;
            s_info_page = info;
            struct timespec ts_now;
            clock_gettime(CLOCK_MONOTONIC, &ts_now);
            s_mock_mono = (uint64_t)ts_now.tv_sec * 1000000000ull + (uint64_t)ts_now.tv_nsec;
            s_host_ok = true;
            auto mock_real = +[](VkDevice, uint32_t n, const VkCalibratedTimestampInfoKHR *h, uint64_t *ts_p, uint64_t *dev_max) -> VkResult {
                for (uint32_t i = 0; i < n; i++) {
                    VkTimeDomainKHR want = (i & 1) ? VK_TIME_DOMAIN_CLOCK_MONOTONIC_KHR : VK_TIME_DOMAIN_DEVICE_KHR;
                    if (h[i].timeDomain != want) s_host_ok = false;
                    ts_p[i] = (i & 1) ? s_mock_mono : 0x1122334455667788ull;
                }
                if (dev_max) *dev_max = 1234;
                /* Mutate guest info AND protect page 0 PROT_NONE before returning VK_SUCCESS:
                 * calibrated_timestamps must NOT re-read guest info! */
                for (uint32_t i = 0; i < n; i++) s_info_page[i].timeDomain = VK_TIME_DOMAIN_DEVICE_KHR;
                mprotect(s_info_page, 4096, PROT_NONE);
                return VK_SUCCESS;
            };
            memset(out_ts, 0, 20 * sizeof(uint64_t));
            *max_dev = 0;
            VkResult r = calibrated_timestamps(mock_real, (VkDevice)(uintptr_t)0x1, 20, info, out_ts, max_dev);
            mprotect(pg, 4096, PROT_READ | PROT_WRITE);
            uint64_t bias = (uint64_t)tt_suspend_bias_ns_at((int64_t)s_mock_mono);
            uint64_t want_qpc = (s_mock_mono + bias) / 100;
            bool ts_ok = (r == VK_SUCCESS && s_host_ok && *max_dev == 1234);
            for (int i = 0; i < 20 && ts_ok; i++) {
                if (i & 1) {
                    int64_t d = (int64_t)out_ts[i] - (int64_t)want_qpc;
                    if (d < 0) d = -d;
                    if (d > 50000000LL) ts_ok = false;
                } else if (out_ts[i] != 0x1122334455667788ull) {
                    ts_ok = false;
                }
            }
            if (ts_ok) bits |= 0x04;
        }
        return bits;
    }
    if (what == 15) {
        /* H15A-3 remote_frame OOM rollback + H15A-7 NULL Wayland proxy guards across all 6 wayland*.cpp files. */
        extern int tt_wl_h15a_foreign_test(HWND);
        extern int tt_wl_h15a_disconnect_test(HWND);
        extern int tt_wl_h15a_surf_test(HWND);
        extern int tt_wl_h15a_input_test(HWND);
        extern int tt_wl_h15a_popup_test(HWND);
        extern int tt_wl_h15a_clip_test(void);
        int bits = 0;
        if (tt_wl_h15a_foreign_test(hwnd)) bits |= 0x01;
        if (tt_wl_h15a_disconnect_test(hwnd)) bits |= 0x02;
        if (tt_wl_h15a_surf_test(hwnd)) bits |= 0x04;
        if (tt_wl_h15a_input_test(hwnd)) bits |= 0x08;
        if (tt_wl_h15a_popup_test(hwnd)) bits |= 0x10;
        if (tt_wl_h15a_clip_test()) bits |= 0x20;
        return bits;
    }
    if (what == 16) {
        /* H24 #2 (WSI_PENDING slot races) & #3 (vk_nosuspend around ICD calls) deterministic unit checks. */
        int bits = 0;
        VkDevice d1 = (VkDevice)(uintptr_t)0x240011, d2 = (VkDevice)(uintptr_t)0x240022;
        VkSurfaceKHR s1 = (VkSurfaceKHR)(uintptr_t)0x240111, s2 = (VkSurfaceKHR)(uintptr_t)0x240222, s3 = (VkSurfaceKHR)(uintptr_t)0x240333;
        VkSwapchainKHR sc1 = (VkSwapchainKHR)(uintptr_t)0x241111, sc2 = (VkSwapchainKHR)(uintptr_t)0x242222, sc3 = (VkSwapchainKHR)(uintptr_t)0x243333;
        static int h24_phase, h24_dsc_cnt, h24_ns_bad;
        static VkDevice h24_d1, h24_d2;
        static VkSurfaceKHR h24_s1, h24_s2;
        static VkSwapchainKHR h24_sc1, h24_sc2, h24_sc3, h24_live2;
        static HWND h24_hwnd;
        h24_d1 = d1; h24_d2 = d2; h24_s1 = s1; h24_s2 = s2;
        h24_sc1 = sc1; h24_sc2 = sc2; h24_sc3 = sc3; h24_live2 = VK_NULL_HANDLE;
        h24_hwnd = hwnd; h24_dsc_cnt = 0; h24_ns_bad = 0;
        auto mock_dsc = +[](VkDevice, VkSwapchainKHR, const VkAllocationCallbacks *) {
            if (tt_nosuspend <= 0) h24_ns_bad++;
            h24_dsc_cnt++;
        };
        auto mock_cs = +[](VkDevice dev, const VkSwapchainCreateInfoKHR *ci, const VkAllocationCallbacks *, VkSwapchainKHR *out) -> VkResult {
            if (tt_nosuspend <= 0) h24_ns_bad++;
            if (h24_phase == 1 && ci->surface == h24_s1) {
                /* Surface destroyed while slot 1 is WSI_PENDING, then another create allocates live sc2 */
                wsi_surface_destroyed(h24_s1);
                VkSwapchainCreateInfoKHR ci2 = *ci;
                ci2.surface = h24_s2;
                wsi_create_swapchain(h24_d2, &ci2, &h24_live2, NULL, false);
                *out = h24_sc1;
                return VK_SUCCESS;
            }
            if (h24_phase == 2 && ci->surface == h24_s1) {
                /* Device destroyed while slot 1 is WSI_PENDING, then another create allocates live sc2 */
                wsi_device_destroyed(h24_d1);
                VkSwapchainCreateInfoKHR ci2 = *ci;
                ci2.surface = h24_s2;
                wsi_create_swapchain(h24_d2, &ci2, &h24_live2, NULL, false);
                *out = h24_sc1;
                return VK_SUCCESS;
            }
            if (h24_phase == 3 && ci->surface == h24_s1) {
                /* DestroyWindow races with WSI_PENDING on headless surface */
                wsi_window_destroying(h24_hwnd);
                *out = h24_sc3;
                return VK_SUCCESS;
            }
            *out = h24_sc2;
            return VK_SUCCESS;
        };
        auto saved_cs = __atomic_exchange_n(&tt_real_vkCreateSwapchainKHR, mock_cs, __ATOMIC_ACQ_REL);
        auto saved_dsc = __atomic_exchange_n(&tt_real_vkDestroySwapchainKHR, mock_dsc, __ATOMIC_ACQ_REL);
        surface_map(s1, hwnd, NULL, NULL, false);
        surface_map(s2, hwnd, NULL, NULL, false);
        surface_map(s3, hwnd, NULL, NULL, false);
        VkSwapchainCreateInfoKHR ci = { VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR };
        ci.surface = s1; ci.imageExtent = { 64, 64 }; ci.imageFormat = VK_FORMAT_B8G8R8A8_UNORM; ci.minImageCount = 2;
        /* Bit 0: surface destroyed during WSI_PENDING -> slot not stolen by live sc2, sc1 destroyed, returns SURFACE_LOST */
        h24_phase = 1; h24_dsc_cnt = 0; h24_live2 = VK_NULL_HANDLE;
        VkSwapchainKHR out1 = VK_NULL_HANDLE;
        VkResult r1 = wsi_create_swapchain(d1, &ci, &out1, NULL, false);
        bool sc2_intact = false;
        {
            tt::SysvScopedLock l(wsi_lock);
            for (const auto &c : wsi_chains)
                if (c.sc == sc2 && c.dev == d2 && c.surface == s2 && !c.canceled) sc2_intact = true;
            for (const auto &c : wsi_chains)
                if (c.sc == sc1 || c.sc == WSI_PENDING) sc2_intact = false;
        }
        if (r1 == VK_ERROR_SURFACE_LOST_KHR && h24_live2 == sc2 && sc2_intact && h24_dsc_cnt == 1) bits |= 0x01;
        wsi_destroy_swapchain(d2, sc2);
        /* Bit 1: device destroyed during WSI_PENDING -> slot not stolen by live sc2, sc1 NOT destroyed on dead dev, returns DEVICE_LOST */
        h24_phase = 2; h24_dsc_cnt = 0; h24_live2 = VK_NULL_HANDLE;
        VkResult r2 = wsi_create_swapchain(d1, &ci, &out1, NULL, false);
        sc2_intact = false;
        {
            tt::SysvScopedLock l(wsi_lock);
            for (const auto &c : wsi_chains)
                if (c.sc == sc2 && c.dev == d2 && c.surface == s2 && !c.canceled) sc2_intact = true;
            for (const auto &c : wsi_chains)
                if (c.sc == sc1 || c.sc == WSI_PENDING) sc2_intact = false;
        }
        if (r2 == VK_ERROR_DEVICE_LOST && h24_live2 == sc2 && sc2_intact && h24_dsc_cnt == 0) bits |= 0x02;
        wsi_destroy_swapchain(d2, sc2);
        /* Bit 2: wsi_window_destroying during WSI_PENDING marks slot->destroyed so published headless swapchain reports lost */
        h24_phase = 3;
        VkSwapchainKHR out3 = VK_NULL_HANDLE;
        VkResult r3 = wsi_create_swapchain(d1, &ci, &out3, NULL, false);
        int pmode = (r3 == VK_SUCCESS && out3 == sc3) ? wsi_mark_presented_slow(&out3, 1) : 0;
        if (pmode == 2) bits |= 0x04;
        wsi_destroy_swapchain(d1, sc3);
        void *uwls = NULL; struct tt_wl_window *uww = NULL; struct tt_wl_child *uchild = NULL;
        surface_unmap(s1, &uwls, &uww, &uchild);
        surface_unmap(s2, &uwls, &uww, &uchild);
        surface_unmap(s3, &uwls, &uww, &uchild);
        __atomic_store_n(&tt_real_vkCreateSwapchainKHR, saved_cs, __ATOMIC_RELEASE);
        __atomic_store_n(&tt_real_vkDestroySwapchainKHR, saved_dsc, __ATOMIC_RELEASE);

        /* Bit 3 & 4: vk_nosuspend verified inside vkDestroySurfaceKHR, surface_table_full, rswap_free, make_images, vkDestroyDevice */
        static int h24_ns_hits;
        h24_ns_hits = 0; h24_ns_bad = 0;
        auto m_dsurf = +[](VkInstance, VkSurfaceKHR, const VkAllocationCallbacks *) { if (tt_nosuspend > 0) h24_ns_hits++; else h24_ns_bad++; };
        auto m_dimg = +[](VkDevice, VkImage, const VkAllocationCallbacks *) { if (tt_nosuspend > 0) h24_ns_hits++; else h24_ns_bad++; };
        auto m_fmem = +[](VkDevice, VkDeviceMemory, const VkAllocationCallbacks *) { if (tt_nosuspend > 0) h24_ns_hits++; else h24_ns_bad++; };
        auto m_dfen = +[](VkDevice, VkFence, const VkAllocationCallbacks *) { if (tt_nosuspend > 0) h24_ns_hits++; else h24_ns_bad++; };
        auto m_ddev = +[](VkDevice, const VkAllocationCallbacks *) { if (tt_nosuspend > 0) h24_ns_hits++; else h24_ns_bad++; };
        auto m_mp = +[](VkPhysicalDevice, VkPhysicalDeviceMemoryProperties *p) {
            if (tt_nosuspend > 0) h24_ns_hits++; else h24_ns_bad++;
            memset(p, 0, sizeof *p); p->memoryTypeCount = 1; p->memoryTypes[0].propertyFlags = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT;
        };
        auto m_cimg = +[](VkDevice, const VkImageCreateInfo *, const VkAllocationCallbacks *, VkImage *o) -> VkResult {
            if (tt_nosuspend > 0) h24_ns_hits++; else h24_ns_bad++;
            *o = (VkImage)(uintptr_t)0x24AA; return VK_SUCCESS;
        };
        auto m_req = +[](VkDevice, VkImage, VkMemoryRequirements *r) {
            if (tt_nosuspend > 0) h24_ns_hits++; else h24_ns_bad++;
            *r = { 4096, 4096, 1 };
        };
        auto m_amem = +[](VkDevice, const VkMemoryAllocateInfo *, const VkAllocationCallbacks *, VkDeviceMemory *o) -> VkResult {
            if (tt_nosuspend > 0) h24_ns_hits++; else h24_ns_bad++;
            *o = (VkDeviceMemory)(uintptr_t)0x24BB; return VK_SUCCESS;
        };
        auto m_bind = +[](VkDevice, VkImage, VkDeviceMemory, VkDeviceSize) -> VkResult {
            if (tt_nosuspend > 0) h24_ns_hits++; else h24_ns_bad++;
            return VK_SUCCESS;
        };
        auto m_gfd = +[](VkDevice, const VkMemoryGetFdInfoKHR *, int *fd) -> VkResult {
            if (tt_nosuspend > 0) h24_ns_hits++; else h24_ns_bad++;
            *fd = memfd_create("h24_vk", MFD_CLOEXEC); return *fd >= 0 ? VK_SUCCESS : VK_ERROR_OUT_OF_HOST_MEMORY;
        };
        auto m_gmod = +[](VkDevice, VkImage, VkImageDrmFormatModifierPropertiesEXT *p) -> VkResult {
            if (tt_nosuspend > 0) h24_ns_hits++; else h24_ns_bad++;
            p->drmFormatModifier = 0; return VK_SUCCESS;
        };
        auto m_lay = +[](VkDevice, VkImage, const VkImageSubresource *, VkSubresourceLayout *l) {
            if (tt_nosuspend > 0) h24_ns_hits++; else h24_ns_bad++;
            *l = { 0, 4096, 256, 0, 0 };
        };
        auto sv_dsurf = __atomic_exchange_n(&tt_real_vkDestroySurfaceKHR, m_dsurf, __ATOMIC_ACQ_REL);
        auto sv_dimg = __atomic_exchange_n(&tt_real_vkDestroyImage, m_dimg, __ATOMIC_ACQ_REL);
        auto sv_fmem = __atomic_exchange_n(&tt_real_vkFreeMemory, m_fmem, __ATOMIC_ACQ_REL);
        auto sv_dfen = __atomic_exchange_n(&tt_real_vkDestroyFence, m_dfen, __ATOMIC_ACQ_REL);
        auto sv_ddev = __atomic_exchange_n(&tt_real_vkDestroyDevice, m_ddev, __ATOMIC_ACQ_REL);
        auto sv_mp = __atomic_exchange_n(&tt_real_vkGetPhysicalDeviceMemoryProperties, m_mp, __ATOMIC_ACQ_REL);
        auto sv_cimg = __atomic_exchange_n(&tt_real_vkCreateImage, m_cimg, __ATOMIC_ACQ_REL);
        auto sv_req = __atomic_exchange_n(&tt_real_vkGetImageMemoryRequirements, m_req, __ATOMIC_ACQ_REL);
        auto sv_amem = __atomic_exchange_n(&tt_real_vkAllocateMemory, m_amem, __ATOMIC_ACQ_REL);
        auto sv_bind = __atomic_exchange_n(&tt_real_vkBindImageMemory, m_bind, __ATOMIC_ACQ_REL);
        auto sv_lay = __atomic_exchange_n(&tt_real_vkGetImageSubresourceLayout, m_lay, __ATOMIC_ACQ_REL);

        VkSurfaceKHR tmp_s = (VkSurfaceKHR)(uintptr_t)0x2499;
        surface_table_full((VkInstance)(uintptr_t)0x2401, &tmp_s);
        tt_vk_special_vkDestroySurfaceKHR((VkInstance)(uintptr_t)0x2401, (VkSurfaceKHR)(uintptr_t)0x2498, NULL);
        void *fake_ddev_mem = NULL;
        tt_vk_special_vkDestroyDevice((VkDevice)&fake_ddev_mem, NULL);
        if (h24_ns_hits == 3 && h24_ns_bad == 0 && tt_nosuspend == 0) bits |= 0x08;

        int sp[2] = { -1, -1 };
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sp) == 0) {
            dev_rec *dr = new (std::nothrow) dev_rec();
            rswap *rs = new (std::nothrow) rswap();
            if (dr && rs) {
                dr->dev = d1; dr->pd = (VkPhysicalDevice)(uintptr_t)0x2402;
                dr->get_memory_fd = m_gfd; dr->get_modifier = m_gmod;
                rs->dev = d1; rs->d = dev_ref(dr); rs->sock = sp[0]; rs->w = 64; rs->h = 64;
                rs->fence = (VkFence)(uintptr_t)0x24CC;
                const uint64_t mods[1] = { 0 };
                h24_ns_hits = 0; h24_ns_bad = 0;
                bool mi_ok = make_images(rs, d1, &ci, mods, 1, 0x34325258u, 1);
                rswap_free(rs, d1);   /* closes sp[0] and destroys image/mem/fence under vk_nosuspend */
                /* make_images hits 8 ICD fns + rswap_free hits 3 ICD fns = 11 total */
                if (mi_ok && h24_ns_hits == 11 && h24_ns_bad == 0 && tt_nosuspend == 0) bits |= 0x10;
            } else {
                close(sp[0]); delete rs; dev_unref(dr);
            }
            close(sp[1]);
        }
        __atomic_store_n(&tt_real_vkDestroySurfaceKHR, sv_dsurf, __ATOMIC_RELEASE);
        __atomic_store_n(&tt_real_vkDestroyImage, sv_dimg, __ATOMIC_RELEASE);
        __atomic_store_n(&tt_real_vkFreeMemory, sv_fmem, __ATOMIC_RELEASE);
        __atomic_store_n(&tt_real_vkDestroyFence, sv_dfen, __ATOMIC_RELEASE);
        __atomic_store_n(&tt_real_vkDestroyDevice, sv_ddev, __ATOMIC_RELEASE);
        __atomic_store_n(&tt_real_vkGetPhysicalDeviceMemoryProperties, sv_mp, __ATOMIC_RELEASE);
        __atomic_store_n(&tt_real_vkCreateImage, sv_cimg, __ATOMIC_RELEASE);
        __atomic_store_n(&tt_real_vkGetImageMemoryRequirements, sv_req, __ATOMIC_RELEASE);
        __atomic_store_n(&tt_real_vkAllocateMemory, sv_amem, __ATOMIC_RELEASE);
        __atomic_store_n(&tt_real_vkBindImageMemory, sv_bind, __ATOMIC_RELEASE);
        __atomic_store_n(&tt_real_vkGetImageSubresourceLayout, sv_lay, __ATOMIC_RELEASE);
        return bits;
    }
    if (what == 17) {
        /* H25 P0 #1 (vk_nosuspend on all 7 hand-exported Win32 external mem/sem/fence entry points)
         * & H25 P1 #5 (remote swapchain vkAcquireNextImage(2)KHR restores free_ on tt_poke_copy fail). */
        int bits = 0;
        static int h25_ns_hits, h25_ns_bad;
        static bool h25_props_fail;
        h25_ns_hits = 0; h25_ns_bad = 0; h25_props_fail = false;
        auto m_gmfd = +[](VkDevice, const VkMemoryGetFdInfoKHR *, int *fd) -> VkResult {
            if (tt_nosuspend > 0) h25_ns_hits++; else h25_ns_bad++;
            *fd = memfd_create("h25_mem", MFD_CLOEXEC);
            return *fd >= 0 ? VK_SUCCESS : VK_ERROR_OUT_OF_HOST_MEMORY;
        };
        auto m_gmfp = +[](VkDevice, VkExternalMemoryHandleTypeFlagBits, int, VkMemoryFdPropertiesKHR *p) -> VkResult {
            if (tt_nosuspend > 0) h25_ns_hits++; else h25_ns_bad++;
            if (h25_props_fail) return VK_ERROR_INVALID_EXTERNAL_HANDLE;
            p->memoryTypeBits = 0x5u;
            return VK_SUCCESS;
        };
        auto m_mp = +[](VkPhysicalDevice, VkPhysicalDeviceMemoryProperties *p) {
            if (tt_nosuspend > 0) h25_ns_hits++; else h25_ns_bad++;
            memset(p, 0, sizeof *p);
            p->memoryTypeCount = 3;
        };
        auto m_gsfd = +[](VkDevice, const VkSemaphoreGetFdInfoKHR *, int *fd) -> VkResult {
            if (tt_nosuspend > 0) h25_ns_hits++; else h25_ns_bad++;
            *fd = memfd_create("h25_sem", MFD_CLOEXEC);
            return *fd >= 0 ? VK_SUCCESS : VK_ERROR_OUT_OF_HOST_MEMORY;
        };
        auto m_isfd = +[](VkDevice, const VkImportSemaphoreFdInfoKHR *fi) -> VkResult {
            if (tt_nosuspend > 0) h25_ns_hits++; else h25_ns_bad++;
            if (fi && fi->fd >= 0) close(fi->fd);
            return VK_SUCCESS;
        };
        auto m_gffd = +[](VkDevice, const VkFenceGetFdInfoKHR *, int *fd) -> VkResult {
            if (tt_nosuspend > 0) h25_ns_hits++; else h25_ns_bad++;
            *fd = memfd_create("h25_fen", MFD_CLOEXEC);
            return *fd >= 0 ? VK_SUCCESS : VK_ERROR_OUT_OF_HOST_MEMORY;
        };
        auto m_iffd = +[](VkDevice, const VkImportFenceFdInfoKHR *fi) -> VkResult {
            if (tt_nosuspend > 0) h25_ns_hits++; else h25_ns_bad++;
            if (fi && fi->fd >= 0) close(fi->fd);
            return VK_SUCCESS;
        };
        VkDevice fdev = (VkDevice)(uintptr_t)0x25D01;
        VkPhysicalDevice fpd = (VkPhysicalDevice)(uintptr_t)0x25F01;
        ext_win32_dev drec = {};
        drec.dev = fdev; drec.pd = fpd;
        drec.ext_mem_win32 = drec.ext_nv_mem_win32 = drec.ext_sem_win32 = drec.ext_fence_win32 = true;
        drec.get_memory_fd = m_gmfd; drec.get_memory_fd_props = m_gmfp;
        drec.get_semaphore_fd = m_gsfd; drec.import_semaphore_fd = m_isfd;
        drec.get_fence_fd = m_gffd; drec.import_fence_fd = m_iffd;
        VkDeviceMemory m_khr = (VkDeviceMemory)(uintptr_t)0x2501, m_nv = (VkDeviceMemory)(uintptr_t)0x2502;
        VkSemaphore s_exp = (VkSemaphore)(uintptr_t)0x2503, s_imp = (VkSemaphore)(uintptr_t)0x2504;
        VkFence f_exp = (VkFence)(uintptr_t)0x2505, f_imp = (VkFence)(uintptr_t)0x2506;
        auto sv_mp = __atomic_exchange_n(&tt_real_vkGetPhysicalDeviceMemoryProperties, m_mp, __ATOMIC_ACQ_REL);
        {
            tt::SysvScopedLock l(vk_lock);
            ext_win32_devs()->push_back(drec);
            if (auto [it, ins] = ext_mem_exports()->try_emplace({ fdev, (uint64_t)m_khr }); true) {
                it->second.export_types = VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT;
                if (ins) ext_mem_bloom.add_locked((uint64_t)m_khr);
            }
            if (auto [it, ins] = ext_mem_exports()->try_emplace({ fdev, (uint64_t)m_nv }); true) {
                it->second.nv_export_types = VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT_NV;
                if (ins) ext_mem_bloom.add_locked((uint64_t)m_nv);
            }
            if (auto [it, ins] = ext_sem_exports()->try_emplace({ fdev, (uint64_t)s_exp }); true) {
                it->second.export_types = VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT;
                if (ins) ext_sem_bloom.add_locked((uint64_t)s_exp);
            }
            if (auto [it, ins] = ext_fence_exports()->try_emplace({ fdev, (uint64_t)f_exp }); true) {
                it->second.export_types = VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT;
                if (ins) ext_fence_bloom.add_locked((uint64_t)f_exp);
            }
        }
        HANDLE hm = NULL, hnv = NULL, hs = NULL, hf = NULL;
        VkMemoryGetWin32HandleInfoKHR_ mgi = { VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL, m_khr, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
        VkResult r1 = tt_vkGetMemoryWin32HandleKHR(fdev, &mgi, &hm);
        VkResult r2 = tt_vkGetMemoryWin32HandleNV(fdev, m_nv, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT_NV, &hnv);
        VkMemoryWin32HandlePropertiesKHR_ mp1 = { VK_STRUCTURE_TYPE_MEMORY_WIN32_HANDLE_PROPERTIES_KHR, NULL, 0 };
        VkMemoryWin32HandlePropertiesKHR_ mp2 = { VK_STRUCTURE_TYPE_MEMORY_WIN32_HANDLE_PROPERTIES_KHR, NULL, 0 };
        VkResult r3a = tt_vkGetMemoryWin32HandlePropertiesKHR(fdev, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT, hm, &mp1);
        h25_props_fail = true;
        VkResult r3b = tt_vkGetMemoryWin32HandlePropertiesKHR(fdev, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT, hm, &mp2);
        VkSemaphoreGetWin32HandleInfoKHR_ sgi = { VK_STRUCTURE_TYPE_SEMAPHORE_GET_WIN32_HANDLE_INFO_KHR, NULL, s_exp, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
        VkResult r4 = tt_vkGetSemaphoreWin32HandleKHR(fdev, &sgi, &hs);
        VkImportSemaphoreWin32HandleInfoKHR_ sii = { VK_STRUCTURE_TYPE_IMPORT_SEMAPHORE_WIN32_HANDLE_INFO_KHR, NULL, s_imp, VK_SEMAPHORE_IMPORT_TEMPORARY_BIT, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT, hs, NULL };
        VkResult r5 = tt_vkImportSemaphoreWin32HandleKHR(fdev, &sii);
        VkFenceGetWin32HandleInfoKHR_ fgi = { VK_STRUCTURE_TYPE_FENCE_GET_WIN32_HANDLE_INFO_KHR, NULL, f_exp, VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
        VkResult r6 = tt_vkGetFenceWin32HandleKHR(fdev, &fgi, &hf);
        VkImportFenceWin32HandleInfoKHR_ fii = { VK_STRUCTURE_TYPE_IMPORT_FENCE_WIN32_HANDLE_INFO_KHR, NULL, f_imp, VK_FENCE_IMPORT_TEMPORARY_BIT, VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT, hf, NULL };
        VkResult r7 = tt_vkImportFenceWin32HandleKHR(fdev, &fii);
        if (r1 == VK_SUCCESS && r2 == VK_SUCCESS && r3a == VK_SUCCESS && mp1.memoryTypeBits == 0x5u &&
            r3b == VK_SUCCESS && mp2.memoryTypeBits == 0x7u && r4 == VK_SUCCESS && r5 == VK_SUCCESS &&
            r6 == VK_SUCCESS && r7 == VK_SUCCESS && h25_ns_hits == 9 && h25_ns_bad == 0 && tt_nosuspend == 0)
            bits |= 0x01;
        auto close_if_any = [](HANDLE h) {
            if (h) {
                if (tt::Ref o = tt::handle(h, 0)) tt_handle_close_if(h, o.get());
            }
        };
        close_if_any(hm);
        close_if_any(hnv);
        close_if_any(hs);
        close_if_any(hf);
        ext_win32_device_destroyed(fdev);
        __atomic_store_n(&tt_real_vkGetPhysicalDeviceMemoryProperties, sv_mp, __ATOMIC_RELEASE);

        /* Bit 1 & 2: remote vkAcquireNextImageKHR / vkAcquireNextImage2KHR rollback free_ on tt_poke_copy fail */
        static void *h25_prot_page;
        h25_prot_page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        int sp[2] = { -1, -1 };
        if (h25_prot_page != MAP_FAILED && socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sp) == 0) {
            auto m_prot_sem = +[](VkDevice, const VkImportSemaphoreFdInfoKHR *) -> VkResult {
                mprotect(h25_prot_page, 4096, PROT_NONE);
                return VK_SUCCESS;
            };
            rswap *rs = new (std::nothrow) rswap();
            dev_rec *dr = new (std::nothrow) dev_rec();
            if (rs && dr) {
                VkSwapchainKHR sc = (VkSwapchainKHR)(uintptr_t)rs;
                dr->dev = fdev; dr->import_semaphore_fd = m_prot_sem;
                rs->dev = fdev; rs->shadow = sc; rs->sock = sp[0]; rs->d = dev_ref(dr);
                bool pushed = false;
                if (tt::try_vec_grow(rs->images, rs->images.size() + 1u)) {
                    rs->images.push_back({ VK_NULL_HANDLE, VK_NULL_HANDLE, true, 0, 0, 0 });
                    tt::SysvScopedLock l(vk_lock);
                    if (tt::try_vec_grow(rswaps, rswaps.size() + 1u)) {
                        rswaps.push_back(rs);
                        __atomic_store_n(&nremote, (int)rswaps.size(), __ATOMIC_RELEASE);
                        pushed = true;
                    }
                }
                if (pushed) {
                    uint32_t *bad_idx = (uint32_t *)h25_prot_page;
                    VkResult a1 = tt_vk_special_vkAcquireNextImageKHR(fdev, sc, 0, (VkSemaphore)(uintptr_t)1, VK_NULL_HANDLE, bad_idx);
                    uint32_t ok_idx = 99;
                    VkResult a1_retry = tt_vk_special_vkAcquireNextImageKHR(fdev, sc, 0, VK_NULL_HANDLE, VK_NULL_HANDLE, &ok_idx);
                    if (a1 == VK_ERROR_OUT_OF_HOST_MEMORY && a1_retry == VK_SUCCESS && ok_idx == 0) bits |= 0x02;

                    { tt::SysvScopedLock l(rs->mu); rs->images[0].free_ = true; }
                    mprotect(h25_prot_page, 4096, PROT_READ | PROT_WRITE);
                    VkAcquireNextImageInfoKHR ai = { VK_STRUCTURE_TYPE_ACQUIRE_NEXT_IMAGE_INFO_KHR, NULL, sc, 0, (VkSemaphore)(uintptr_t)1, VK_NULL_HANDLE, 1 };
                    VkResult a2 = tt_vk_special_vkAcquireNextImage2KHR(fdev, &ai, bad_idx);
                    ai.semaphore = VK_NULL_HANDLE;
                    ok_idx = 99;
                    VkResult a2_retry = tt_vk_special_vkAcquireNextImage2KHR(fdev, &ai, &ok_idx);
                    if (a2 == VK_ERROR_OUT_OF_HOST_MEMORY && a2_retry == VK_SUCCESS && ok_idx == 0) bits |= 0x04;

                    tt_vk_special_vkDestroySwapchainKHR(fdev, sc, NULL);
                } else {
                    delete rs; close(sp[0]);
                }
            } else {
                delete rs; dev_unref(dr); close(sp[0]);
            }
            close(sp[1]);
        }
        if (h25_prot_page != MAP_FAILED) munmap(h25_prot_page, 4096);
        h25_prot_page = NULL;
        return bits;
    }
    if (what == 18) return keep_for ? 1 : 0;
    if (what == 19) {
        extern int tt_gl_h25_postwait_test(HDC dc);
        return tt_gl_h25_postwait_test((HDC)hwnd);
    }
    int drm = sync_drm(), r = 0;
    if (what == 1) {
        if (drm < 0) return -1;
        uint32_t tl = so_create(drm), carrier = so_create(drm);
        uint64_t p1 = 1, p2 = 2;
        if (tl && carrier && tl != carrier) r |= 1;
        if (so_wait(drm, &tl, &p1, 0, 0) == -1 && so_wait(drm, &tl, &p1, 1, 0) == -1) r |= 2;   /* nothing to wait for; a point nobody made */
        if (!so_set_point(drm, carrier, 0, 1, -1) && !so_set_point(drm, carrier, tl, 0, -1) && so_wait(drm, &tl, &p1, 1, 0) == -1) r |= 4;   /* no timeline, point 0 */
        uint64_t t0 = tt_monotonic_100ns();
        int k = so_wait(drm, &tl, &p1, 1, 30);
        uint64_t waited = (tt_monotonic_100ns() - t0) / 10000;
        if (k == -1 && waited >= 25 && waited < 2000) r |= 8;   /* a timed wait ends without a signal */
        int ev = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        uint64_t v = 0;
        bool watched = so_eventfd(drm, tl, 1, ev);
        auto read_ev_eintr = [&](int efd) {
            ssize_t rr;
            do { rr = read(efd, &v, sizeof v); } while (rr < 0 && errno == EINTR);
            return rr;
        };
        if (!so_eventfd(drm, 0, 1, ev) && !so_eventfd(drm, tl, 1, -1) && (!watched || (read_ev_eintr(ev) < 0 && errno == EAGAIN))) r |= 16;   /* no handle, no eventfd; quiet before the signal */
        bool cpuw = false, cpuw1 = false;   /* whether it waited for a fence on the CPU (TITANIA_XP_STATS counts that) */
        if (so_set_point(drm, carrier, tl, 1, -1, &cpuw1) && !cpuw1 && so_wait(drm, &tl, &p1, 1, 0) == 0 && so_wait(drm, &tl, &p2, 1, 0) == -1) r |= 32;   /* signalled now; the next point is not */
        if (!watched || (tt_poll_fd_eintr(ev, POLLIN, 1000) == 1 && read_ev_eintr(ev) == (ssize_t)sizeof v)) r |= 64;   /* the eventfd saw it */
        /* a sync file that is none (the kernel refuses it): the point is still signalled, never left pending */
        int nul = tt_open_eintr("/dev/null", O_RDONLY | O_CLOEXEC);
        if (so_set_point(drm, carrier, tl, 2, nul, &cpuw) && cpuw && so_wait(drm, &tl, &p2, 1, 0) == 0) r |= 128;   /* ... and says that it waited */
        close(nul);
        /* a real fence: a point exported as a sync file and carried into the next one */
        struct drm_syncobj_transfer tr = {}; tr.src_handle = tl; tr.src_point = 2; tr.dst_handle = carrier;
        struct drm_syncobj_handle ex = {}; ex.handle = carrier; ex.flags = DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE; ex.fd = -1;
        uint64_t p3 = 3;
        if (tt_drm_ioctl(drm, DRM_IOCTL_SYNCOBJ_TRANSFER, &tr) == 0 && tt_drm_ioctl(drm, DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD, &ex) == 0 && ex.fd >= 0
            && so_set_point(drm, carrier, tl, 3, ex.fd) && so_wait(drm, &tl, &p3, 1, 0) == 0) r |= 256;
        if (ex.fd >= 0) close(ex.fd);
        uint32_t other = so_create(drm), two[2] = { other, tl }; uint64_t pts[2] = { 9, 3 };
        if (other && so_wait(drm, two, pts, 2, 0) == 1) r |= 512;   /* the first signalled of several */
        so_destroy(drm, other);
        int fd = so_export(drm, tl);
        if (fd >= 0 && so_export(drm, 0) == -1 && so_export(drm, 0x7FFFFFF0) == -1) r |= 1024;
        if (fd >= 0) close(fd);
        so_destroy(drm, 0); so_destroy(drm, tl); so_destroy(drm, carrier);
        if (so_wait(drm, &tl, &p1, 1, 0) == -1 && !so_signal(drm, tl, 1)) r |= 2048;   /* destroyed handles */
        close(ev);
        return r;
    }
    int sock = tt_xwin_channel(hwnd, NULL);
    if (sock < 0) return -1;
    static tt_xp_formats f;
    int fd;
    ssize_t n = tt_xp_recv(sock, &f, sizeof f, &fd, 5000);
    if (fd >= 0) close(fd);
    if (n < (ssize_t)offsetof(tt_xp_formats, f) || f.op != XP_FORMATS) { close(sock); return -1; }
    if (f.flags & XPF_SYNCOBJ) r |= 1;
    /* a frame the owner cannot show comes back, naming the present */
    auto bounced = [&](uint32_t id, uint64_t point) {
        tt_xp_msg m = {}; m.op = XP_PRESENT; m.id = id; m.flags = 2; m.point = point;
        if (!tt_xp_send(sock, &m, sizeof m, -1)) return false;
        tt_xp_msg a = {}; int afd;
        ssize_t k;
        do { k = tt_xp_recv(sock, &a, sizeof a, &afd, 3000); if (afd >= 0) close(afd); } while (k > 0 && a.op != XP_RELEASE);   /* not a list of formats in between */
        return k == (ssize_t)sizeof a && a.op == XP_RELEASE && a.id == id && a.point == point;
    };
    auto timeline = [&](uint32_t id, int tfd) { tt_xp_msg m = {}; m.op = XP_TIMELINE; m.id = id; return tt_xp_send(sock, &m, sizeof m, tfd); };
    if (bounced(7, 41)) r |= 2;   /* a point for an image that was never registered */
    int nul = tt_open_eintr("/dev/null", O_RDONLY | O_CLOEXEC);
    bool sent = timeline(XP_TIMELINE_ACQUIRE, nul) && timeline(3, nul);   /* no syncobj: importing it would be a protocol error */
    close(nul);
    sent = sent && timeline(XP_TIMELINE_ACQUIRE, -1) && timeline(3, -1);   /* no fd at all */
    uint32_t tl = drm >= 0 ? so_create(drm) : 0;
    int tfd = tl ? so_export(drm, tl) : -1;
    if (tfd >= 0) {   /* real ones: for an image that does not exist, and the acquire timeline twice (the second replaces the first) */
        sent = sent && timeline(5, tfd) && timeline(XP_TIMELINE_ACQUIRE, tfd) && timeline(XP_TIMELINE_ACQUIRE, tfd);
        close(tfd);
    }
    if (sent) r |= 4;
    if (bounced(5, 42)) r |= 8;    /* the owner still answers; an acquire timeline alone shows nothing */
    if (bounced(6, 0)) r |= 16;    /* an implicitly synchronised frame of an unknown image, as before */
    if (bounced(XP_TIMELINE_ACQUIRE, ~0ull)) r |= 32;
    so_destroy(drm, tl);
    close(sock);
    return r;
}

/* ------------------------------------------------------------------ proc addr */

static PFN_vkVoidFunction win32_func(const char *name)
{
    if (!strcmp(name, "vkCreateWin32SurfaceKHR")) return (PFN_vkVoidFunction)(void *)tt_vkCreateWin32SurfaceKHR;
    if (!strcmp(name, "vkGetPhysicalDeviceWin32PresentationSupportKHR")) return (PFN_vkVoidFunction)(void *)tt_vkGetPhysicalDeviceWin32PresentationSupportKHR;
    return NULL;
}

static PFN_vkVoidFunction win32_dev_func(const char *name, int *ext_kind_out)
{
    if (!strcmp(name, "vkGetMemoryWin32HandleKHR")) { if (ext_kind_out) *ext_kind_out = 1; return (PFN_vkVoidFunction)(void *)tt_vkGetMemoryWin32HandleKHR; }
    if (!strcmp(name, "vkGetMemoryWin32HandlePropertiesKHR")) { if (ext_kind_out) *ext_kind_out = 1; return (PFN_vkVoidFunction)(void *)tt_vkGetMemoryWin32HandlePropertiesKHR; }
    if (!strcmp(name, "vkImportSemaphoreWin32HandleKHR")) { if (ext_kind_out) *ext_kind_out = 2; return (PFN_vkVoidFunction)(void *)tt_vkImportSemaphoreWin32HandleKHR; }
    if (!strcmp(name, "vkGetSemaphoreWin32HandleKHR")) { if (ext_kind_out) *ext_kind_out = 2; return (PFN_vkVoidFunction)(void *)tt_vkGetSemaphoreWin32HandleKHR; }
    if (!strcmp(name, "vkImportFenceWin32HandleKHR")) { if (ext_kind_out) *ext_kind_out = 3; return (PFN_vkVoidFunction)(void *)tt_vkImportFenceWin32HandleKHR; }
    if (!strcmp(name, "vkGetFenceWin32HandleKHR")) { if (ext_kind_out) *ext_kind_out = 3; return (PFN_vkVoidFunction)(void *)tt_vkGetFenceWin32HandleKHR; }
    if (!strcmp(name, "vkGetMemoryWin32HandleNV")) { if (ext_kind_out) *ext_kind_out = 4; return (PFN_vkVoidFunction)(void *)tt_vkGetMemoryWin32HandleNV; }
    return NULL;
}

/* what a program calls: the thunk; while logging the one with the line, and with frame times (frame_trace.cpp) its timed version */
static __attribute__((noinline, cold)) void *guest_fn(const char *name, void *thunk)
{
    if (tt_debug && !strcmp(name, "vkWaitSemaphores")) thunk = (void *)traced_vkWaitSemaphores;
    return tt_frame_vk(name, thunk);
}
static PFN_vkVoidFunction guest_thunk(const tt_vk_func *f)
{
    return (PFN_vkVoidFunction)(__builtin_expect(tt_trace_gate, 0) ? guest_fn(f->name, f->thunk) : f->thunk);
}
static VKT_WINAPI PFN_vkVoidFunction tt_vk_special_vkGetInstanceProcAddr(VkInstance inst, const char *name)
{
    char nbuf[256];
    if (!vk_copy_proc_name(name, nbuf, sizeof nbuf)) return NULL;
    name = nbuf;
    if (!strcmp(name, "titania_hwnd_vrr_active")) return (PFN_vkVoidFunction)(void *)tt_hwnd_vrr_active_ms;
    if (!strcmp(name, "titania_surface_vrr_active")) {
        if (!inst) return (PFN_vkVoidFunction)(void *)tt_vk_titania_surface_vrr_active;
        tt::SysvScopedLock l(vk_lock);
        for (const auto &e : *live_instances()) if (e.inst == inst) return (PFN_vkVoidFunction)(void *)tt_vk_titania_surface_vrr_active;
        return NULL;
    }
    if (!vk_load()) return NULL;
    if (!strcmp(name, "vkGetInstanceProcAddr")) return (PFN_vkVoidFunction)(void *)tt_vk_vkGetInstanceProcAddr;
    PFN_vkVoidFunction w = win32_func(name);
    if (!w) w = win32_dev_func(name, NULL);
    if (w) {
        if (!inst) return NULL;
        tt::SysvScopedLock l(vk_lock);
        for (const auto &e : *live_instances()) if (e.inst == inst) return w;
        return NULL;
    }
    if (!strcmp(name, "vkGetPhysicalDeviceExternalImageFormatPropertiesNV")) {
        if (!inst) return NULL;
        const tt_vk_func *f = find_func(name);
        if (!f) return NULL;
        tt::SysvScopedLock l(vk_lock);
        for (const auto &e : *live_instances()) if (e.inst == inst) return (PFN_vkVoidFunction)f->thunk;
        return NULL;
    }
    if (hidden_func(name)) return NULL;
    const tt_vk_func *f = find_func(name);
    if (!f) {
        if (__builtin_expect(tt_debug, 0)) {
            static unsigned vk_gipa_n;
            if (::tt_trace_budget(&vk_gipa_n, "vkGetInstanceProcAddr unknown command"))
                TT_TRACE("vkGetInstanceProcAddr: unknown command %s\n", name);
        }
        return NULL;
    }
    if (!inst) return f->level == 0 ? (PFN_vkVoidFunction)f->thunk : NULL;
    void *host = NULL;
    {
        tt::SysvScopedLock l(vk_lock);
        auto *v = live_instances();
        bool alive = false;
        for (const auto &e : *v) if (e.inst == inst) { alive = true; break; }
        if (!alive) return NULL;
        int idx = (int)(f - tt_vk_funcs);
        host = (void *)host_gipa(inst, name);
        if (host && dev_state[idx] == DEV_INIT)
            vk_store_real_locked(idx, host);
    }
    if (!host) return NULL;
    return guest_thunk(f);
}

static VKT_WINAPI PFN_vkVoidFunction tt_vk_special_vkGetDeviceProcAddr(VkDevice dev, const char *name)
{
    char nbuf[256];
    if (!dev || !vk_copy_proc_name(name, nbuf, sizeof nbuf)) return NULL;
    name = nbuf;
    if (!strcmp(name, "vkGetDeviceProcAddr")) return (PFN_vkVoidFunction)(void *)tt_vk_vkGetDeviceProcAddr;
    int ext_kind = 0;
    if (PFN_vkVoidFunction w = win32_dev_func(name, &ext_kind)) {
        ext_win32_dev d = {};
        if (!ext_win32_dev_lookup(dev, &d)) return NULL;
        if (ext_kind == 1) return (d.ext_mem_win32 && d.get_memory_fd) ? w : NULL;
        if (ext_kind == 2) return (d.ext_sem_win32 && d.get_semaphore_fd && d.import_semaphore_fd) ? w : NULL;
        if (ext_kind == 3) return (d.ext_fence_win32 && d.get_fence_fd && d.import_fence_fd) ? w : NULL;
        if (ext_kind == 4) return (d.ext_nv_mem_win32 && d.get_memory_fd) ? w : NULL;
        return NULL;
    }
    if (hidden_func(name)) return NULL;
    const tt_vk_func *f = find_func(name);
    if (!f || f->level != 2) return NULL;
    PFN_vkGetDeviceProcAddr real_gdpa = __atomic_load_n(&tt_real_vkGetDeviceProcAddr, __ATOMIC_ACQUIRE);
    if (!real_gdpa) return NULL;
    void *host = NULL;
    { vk_nosuspend ns; host = (void *)real_gdpa(dev, name); }   /* respects enabled extensions */
    if (!host) return NULL;
    /* In single-ICD processes, store the direct ICD pointer (host) into *f->real to bypass
     * libvulkan.so.1's loader trampoline. If multiple ICDs exist or two devices resolve different
     * pointers for the same command, downgrade to a loader trampoline (when available) or to the
     * cold SysV dispatcher (f->disp or special_disp[idx], backed by dev_cache + dev_fns). */
    {
        tt::SysvScopedLock l(vk_lock);
        int idx = (int)(f - tt_vk_funcs);
        void *disp = disp_of(idx);
        if (disp) {
            void *key = NULL;
            if (!tt_peek_ptr(dev, &key)) return NULL;
            auto *df = dev_fns();
            bool updated = false;
            for (auto &e : *df) {
                if (e.key == key && e.idx == idx) { e.fn = host; updated = true; break; }
            }
            if (!updated && tt::try_vec_grow(*df, df->size() + 1)) df->push_back({ key, idx, host });
            dev_cache_set(idx, key, host);
            if (f->has_dev_dispatch || special_direct_ok(name)) {
                if (dev_state[idx] == DEV_INIT) {
                    if (!multi_icd_process) {
                        dev_direct_fn[idx] = host;
                        dev_state[idx] = DEV_DIRECT;
                        vk_store_real_locked(idx, host);
                    } else {
                        dev_downgrade_locked(idx);
                    }
                } else if (dev_state[idx] == DEV_DIRECT) {
                    if (host != dev_direct_fn[idx]) dev_downgrade_locked(idx);
                }
            } else {
                /* Cold SPECIAL commands: prefer loader trampoline when available; if none exists,
                 * use DEV_DIRECT for single-ICD and DEV_MULTI_DISP for multi-ICD so a second
                 * device never clobbers the first device's ICD pointer. */
                void *tramp = find_loader_trampoline(name);
                if (tramp) {
                    dev_state[idx] = DEV_MULTI_TRAMP;
                    vk_store_real_locked(idx, tramp);
                } else if (dev_state[idx] == DEV_INIT) {
                    if (!multi_icd_process) {
                        dev_direct_fn[idx] = host;
                        dev_state[idx] = DEV_DIRECT;
                        vk_store_real_locked(idx, host);
                    } else {
                        dev_downgrade_locked(idx);
                    }
                } else if (dev_state[idx] == DEV_DIRECT && host != dev_direct_fn[idx]) {
                    dev_downgrade_locked(idx);
                }
            }
        } else {
            /* Loader-terminated commands (vkDestroyDevice, etc.) */
            void *tramp = find_loader_trampoline(name);
            vk_store_real_locked(idx, tramp ? tramp : host);
        }
    }
    return guest_thunk(f);
}

/* ------------------------------------------------------------------ export table */

static tt_export vk_exports[TT_VK_NFUNCS + 16];
static tt_export_table vk_table = { "vulkan-1", vk_exports, 0, NULL };
/* Single-threaded host env setup (called from tt_proton_host_env_init right after
 * tt_address_space_init, before any threads start): cap Mesa Lavapipe's software rasterizer
 * thread pool only on 32-bit non-LAA processes, and clear any inherited auto-injected value on
 * x86_64 or 32-bit LAA processes while preserving user-supplied LP_NUM_THREADS. */
void tt_vk_host_env_init(void)
{
    tt_frame_trace_init();
    if (tt_trace_gate) for (size_t i = 0; i < vk_table.count; i++) vk_exports[i].fn = guest_fn(vk_exports[i].name, vk_exports[i].fn);
    xp_stats = tt_xp_stats();
    const char *cur = getenv("LP_NUM_THREADS");
    const char *auto_v = getenv("TITANIA_AUTO_LP_THREADS");
    bool own = !cur || (auto_v && !strcmp(cur, auto_v));
#ifndef __x86_64__
    if (tt_max_app_address() < 0xFFFEFFFFu) {
        if (own) {
            setenv("LP_NUM_THREADS", "2", 1);
            setenv("TITANIA_AUTO_LP_THREADS", "2", 1);
        } else if (auto_v) {
            unsetenv("TITANIA_AUTO_LP_THREADS");
        }
        return;
    }
#endif
    if (cur && own) {
        unsetenv("LP_NUM_THREADS");
        unsetenv("TITANIA_AUTO_LP_THREADS");
    } else if (auto_v) {
        unsetenv("TITANIA_AUTO_LP_THREADS");
    }
}

__attribute__((constructor)) static void vk_register(void)
{
#ifndef __x86_64__
    /* Shrink glibc's default pthread_create(..., NULL, ...) stack size from Linux's 8 MiB
     * RLIMIT_STACK to 1 MiB on 32-bit so host GPU/driver thread pools (Lavapipe/Mesa) do not
     * exhaust a 2 GiB non-LAA address space (guest threads always pass explicit stack sizes). */
    pthread_attr_t def_attr;
    if (pthread_getattr_default_np(&def_attr) == 0) {
        size_t cur_ss = 0;
        if (pthread_attr_getstacksize(&def_attr, &cur_ss) == 0 && cur_ss > (1u << 20)) {
            if (pthread_attr_setstacksize(&def_attr, 1u << 20) == 0)
                pthread_setattr_default_np(&def_attr);
        }
        pthread_attr_destroy(&def_attr);
    }
#endif
    size_t n = 0;
    for (int i = 0; i < TT_VK_NFUNCS; i++) if (!hidden_func(tt_vk_funcs[i].name)) vk_exports[n++] = (tt_export){ tt_vk_funcs[i].name, tt_vk_funcs[i].thunk };
    vk_exports[n++] = (tt_export){ "vkCreateWin32SurfaceKHR", (void *)tt_vkCreateWin32SurfaceKHR };
    vk_exports[n++] = (tt_export){ "vkGetPhysicalDeviceWin32PresentationSupportKHR", (void *)tt_vkGetPhysicalDeviceWin32PresentationSupportKHR };
    vk_exports[n++] = (tt_export){ "vkGetMemoryWin32HandleKHR", (void *)tt_vkGetMemoryWin32HandleKHR };
    vk_exports[n++] = (tt_export){ "vkGetMemoryWin32HandlePropertiesKHR", (void *)tt_vkGetMemoryWin32HandlePropertiesKHR };
    vk_exports[n++] = (tt_export){ "vkImportSemaphoreWin32HandleKHR", (void *)tt_vkImportSemaphoreWin32HandleKHR };
    vk_exports[n++] = (tt_export){ "vkGetSemaphoreWin32HandleKHR", (void *)tt_vkGetSemaphoreWin32HandleKHR };
    vk_exports[n++] = (tt_export){ "vkImportFenceWin32HandleKHR", (void *)tt_vkImportFenceWin32HandleKHR };
    vk_exports[n++] = (tt_export){ "vkGetFenceWin32HandleKHR", (void *)tt_vkGetFenceWin32HandleKHR };
    vk_exports[n++] = (tt_export){ "vkGetMemoryWin32HandleNV", (void *)tt_vkGetMemoryWin32HandleNV };
    vk_table.count = n;
    tt_register_exports(&vk_table);
}

/* ------------------------------------------------------------------ Native-Host D3D bridge (pure SysV) */

/* Thin pure-SysV lifecycle & WSI wrappers shared with src/d3d_native.cpp.
 * Hot rendering/memory/pipeline/descriptor/sync commands NEVER enter here: tt_vk_host_gipa /
 * tt_vk_host_gdpa return direct host libvulkan.so.1 / ICD pointers so native DXVK and vkd3d-proton
 * incur zero ms_abi spills, zero guest probes, and preserve Linux implicit Vulkan layers. */

static VkResult vk_host_create_instance(const VkInstanceCreateInfo *ci, const VkAllocationCallbacks *a, VkInstance *out)
{
    if (!ci || !out) return VK_ERROR_INITIALIZATION_FAILED;
    if (!vk_load()) { tt_vk_failed(VK_ERROR_INITIALIZATION_FAILED); return VK_ERROR_INITIALIZATION_FAILED; }
    const char *eng = (ci->pApplicationInfo && ci->pApplicationInfo->pEngineName) ? ci->pApplicationInfo->pEngineName : "";
    const bool wayland = tt_wl_available();
    std::vector<const char *> exts;
    if (ci->enabledExtensionCount && !tt::try_vec_grow(exts, (size_t)ci->enabledExtensionCount + 2u))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    bool has_surface = false, has_headless = false;
    for (uint32_t i = 0; i < ci->enabledExtensionCount; i++) {
        const char *e = ci->ppEnabledExtensionNames ? ci->ppEnabledExtensionNames[i] : nullptr;
        if (!e) continue;
        if (!strcmp(e, "VK_KHR_win32_surface")) {
            exts.push_back(wayland ? "VK_KHR_wayland_surface" : "VK_EXT_headless_surface");
            has_surface = true;
            if (!wayland) has_headless = true;
        } else {
            if (!strcmp(e, "VK_KHR_wayland_surface") || !strcmp(e, "VK_KHR_surface")) has_surface = true;
            if (!strcmp(e, "VK_EXT_headless_surface")) has_headless = true;
            exts.push_back(e);
        }
    }
    /* Ensure headless surface is available for cross-process/offscreen windows on Wayland. */
    if (has_surface && wayland && !has_headless) {
        PFN_vkEnumerateInstanceExtensionProperties eiep = __atomic_load_n(&tt_real_vkEnumerateInstanceExtensionProperties, __ATOMIC_ACQUIRE);
        uint32_t total = 0;
        VkResult erc = VK_ERROR_INITIALIZATION_FAILED;
        if (eiep) { vk_nosuspend ns; erc = eiep(NULL, &total, NULL); }
        if (erc == VK_SUCCESS && total > 0) {
            std::unique_ptr<VkExtensionProperties[]> all(new (std::nothrow) VkExtensionProperties[total]);
            if (all) {
                uint32_t cap = total;
                VkResult erc2;
                { vk_nosuspend ns; erc2 = eiep(NULL, &total, all.get()); }
                if (erc2 >= 0) {
                    if (total > cap) total = cap;
                    for (uint32_t i = 0; i < total; i++) {
                        if (!strcmp(all[i].extensionName, "VK_EXT_headless_surface")) {
                            exts.push_back("VK_EXT_headless_surface");
                            break;
                        }
                    }
                }
            }
        }
    }
    VkInstanceCreateInfo c = *ci;
    c.enabledExtensionCount = (uint32_t)exts.size();
    c.ppEnabledExtensionNames = exts.empty() ? NULL : exts.data();
    VkInstance inst = VK_NULL_HANDLE;
    VkResult r;
    {
        vk_nosuspend ns;
        r = __atomic_load_n(&tt_real_vkCreateInstance, __ATOMIC_ACQUIRE)(&c, a, &inst);
    }
    if (r == VK_SUCCESS) {
        const uint8_t d3d = !strncmp(eng, "vkd3d", 5) ? 2 : !strcmp(eng, "DXVK") ? 1 : 0;
        bool tracked = false;
        {
            tt::SysvScopedLock l(vk_lock);
            auto *v = live_instances();
            if (tt::try_vec_grow(*v, v->size() + 1)) {
                PFN_vkGetPhysicalDeviceWaylandPresentationSupportKHR wl_sup =
                    (PFN_vkGetPhysicalDeviceWaylandPresentationSupportKHR)host_gipa(inst, "vkGetPhysicalDeviceWaylandPresentationSupportKHR");
                v->push_back({ inst, wl_sup, d3d, ++vk_reg_gen });
                resolve_instance_functions(inst);
                tracked = true;
            }
        }
        if (!tracked) {
            {
                vk_nosuspend ns;
                if (auto real_di = (PFN_vkDestroyInstance)host_gipa(inst, "vkDestroyInstance"))
                    real_di(inst, a);
            }
            r = VK_ERROR_OUT_OF_HOST_MEMORY;
            tt_vk_failed(r);
            return r;
        }
        *out = inst;
        tt_nostop_refresh();
    } else {
        tt_vk_failed(r);
    }
    return r;
}

static void vk_host_destroy_instance(VkInstance inst, const VkAllocationCallbacks *a)
{
    if (!inst) return;
    PFN_vkDestroyInstance real_di = NULL;
    {
        tt::SysvScopedLock l(vk_lock);
        auto *v = live_instances();
        for (auto it = v->begin(); it != v->end(); ++it) {
            if (it->inst == inst) { v->erase(it); break; }
        }
        auto *pm = phys_dev_insts();
        for (auto pit = pm->begin(); pit != pm->end(); )
            pit = (pit->second == inst) ? pm->erase(pit) : std::next(pit);
        real_di = __atomic_load_n(&tt_real_vkDestroyInstance, __ATOMIC_ACQUIRE);
        if (!v->empty()) resolve_remaining_instances_locked();
    }
    if (real_di) { vk_nosuspend ns; real_di(inst, a); }
    tt::SysvScopedLock l(vk_lock);
    if (live_instances()->empty()) dev_dispatch_reset_all_locked();
}

static void vk_host_destroy_device(VkDevice dev, const VkAllocationCallbacks *a)
{
    if (!dev) return;
    km_device_destroyed(dev);
    multiplanar_device_destroyed(dev);
    cpu_icd_device_destroyed(dev);
    ext_win32_device_destroyed(dev);
    wsi_device_destroyed(dev);
    remote_device_destroyed(dev);
    dev_dispatch_forget(dev);
    if (PFN_vkDestroyDevice fn = __atomic_load_n(&tt_real_vkDestroyDevice, __ATOMIC_ACQUIRE)) {
        vk_nosuspend ns;
        fn(dev, a);
    }
#ifndef __x86_64__
    malloc_trim(0);
#endif
}

static VkResult vk_host_create_device(VkPhysicalDevice pd, const VkDeviceCreateInfo *ci, const VkAllocationCallbacks *a, VkDevice *out)
{
    if (!ci || !out) return VK_ERROR_INITIALIZATION_FAILED;
    std::vector<const char *> base_exts;
    if (ci->enabledExtensionCount && !tt::try_vec_grow(base_exts, ci->enabledExtensionCount))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    for (uint32_t i = 0; i < ci->enabledExtensionCount; i++)
        if (ci->ppEnabledExtensionNames && ci->ppEnabledExtensionNames[i])
            base_exts.push_back(ci->ppEnabledExtensionNames[i]);
    std::vector<const char *> exts;
    size_t need = 0;
    if (!tt::checked_add(base_exts.size(), (size_t)8, &need) || !tt::try_vec_grow(exts, need))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    exts.assign(base_exts.begin(), base_exts.end());
    remote_device_extensions(pd, ci, &exts);
    VkDeviceCreateInfo c = *ci;
    c.enabledExtensionCount = (uint32_t)exts.size();
    c.ppEnabledExtensionNames = exts.empty() ? NULL : exts.data();
    PFN_vkCreateDevice real_cd = __atomic_load_n(&tt_real_vkCreateDevice, __ATOMIC_ACQUIRE);
    if (!real_cd) return VK_ERROR_INITIALIZATION_FAILED;
    VkDevice dev = VK_NULL_HANDLE;
    VkResult r;
    {
        vk_nosuspend ns;
        r = real_cd(pd, &c, a, &dev);
        if (r != VK_SUCCESS && exts.size() != base_exts.size()) {
            c.enabledExtensionCount = (uint32_t)base_exts.size();
            c.ppEnabledExtensionNames = base_exts.empty() ? NULL : base_exts.data();
            r = real_cd(pd, &c, a, &dev);
            exts.assign(base_exts.begin(), base_exts.end());
        }
    }
    if (r == VK_SUCCESS) {
        remote_device_created(dev, pd, ci, exts);
        if (!cpu_icd_device_created(dev, pd) || !dev_dispatch_register(dev)) {
            vk_host_destroy_device(dev, a);
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        *out = dev;
        if (__builtin_expect(tt_wl_glass_seen(), 0)) tt_dcomp_hook_glass_d3d();
    }
    return r;
}

static void vk_host_destroy_surface(VkInstance i, VkSurfaceKHR s, const VkAllocationCallbacks *a)
{
    void *wls = NULL;
    struct tt_wl_window *ww = NULL;
    struct tt_wl_child *child = NULL;
    bool keep = false, mapped = false;
    if (s) {
        keep = keep_for && !kept_child && surface_hwnd(s) == keep_for;
        wsi_surface_destroyed(s);
        mapped = surface_unmap(s, &wls, &ww, &child);
    }
    if (PFN_vkDestroySurfaceKHR fn = __atomic_load_n(&tt_real_vkDestroySurfaceKHR, __ATOMIC_ACQUIRE)) {
        vk_nosuspend ns;
        fn(i, s, mapped ? NULL : a);
    }
    if (child) {
        if (keep && !tt_wl_vulkan_surface_dead(wls)) kept_child = child;
        else tt_wl_child_destroy(child);
        wsi_top_changed();
    } else if (wls) {
        tt_wl_vulkan_surface_release(ww, wls);
        wsi_top_changed();
    }
}

static VkResult vk_host_get_surface_caps(VkPhysicalDevice pd, VkSurfaceKHR s, VkSurfaceCapabilitiesKHR *c)
{
    if (surface_is_windowless(s)) return VK_ERROR_SURFACE_LOST_KHR;
    if (!c) return VK_ERROR_OUT_OF_HOST_MEMORY;
    PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR fn = __atomic_load_n(&tt_real_vkGetPhysicalDeviceSurfaceCapabilitiesKHR, __ATOMIC_ACQUIRE);
    if (!fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
    VkResult r;
    { vk_nosuspend ns; r = fn(pd, s, c); }
    if (r == VK_SUCCESS) fix_extent(pd, s, c);
    return r;
}

static VkResult vk_host_get_surface_caps2(VkPhysicalDevice pd, const VkPhysicalDeviceSurfaceInfo2KHR *info, VkSurfaceCapabilities2KHR *c)
{
    if (!info || !c) return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (surface_is_windowless(info->surface)) return VK_ERROR_SURFACE_LOST_KHR;
    PFN_vkGetPhysicalDeviceSurfaceCapabilities2KHR fn = __atomic_load_n(&tt_real_vkGetPhysicalDeviceSurfaceCapabilities2KHR, __ATOMIC_ACQUIRE);
    if (!fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
    VkResult r;
    { vk_nosuspend ns; r = fn(pd, info, c); }
    if (r == VK_SUCCESS) {
        fix_extent(pd, info->surface, &c->surfaceCapabilities);
        for (VkBaseOutStructure *x = (VkBaseOutStructure *)c->pNext; x; x = x->pNext) {
            if (x->sType == VK_STRUCTURE_TYPE_SURFACE_PRESENT_SCALING_CAPABILITIES_KHR) {
                auto *sc = (VkSurfacePresentScalingCapabilitiesKHR *)x;
                if (sc->minScaledImageExtent.width == 0xFFFFFFFFu || sc->minScaledImageExtent.height == 0xFFFFFFFFu)
                    sc->minScaledImageExtent = c->surfaceCapabilities.minImageExtent;
                if (sc->maxScaledImageExtent.width == 0xFFFFFFFFu || sc->maxScaledImageExtent.height == 0xFFFFFFFFu)
                    sc->maxScaledImageExtent = c->surfaceCapabilities.maxImageExtent;
            }
        }
    }
    return r;
}

static VkResult vk_host_create_swapchain(VkDevice dev, const VkSwapchainCreateInfoKHR *ci, const VkAllocationCallbacks *a, VkSwapchainKHR *out)
{
    if (!ci || !out) return VK_ERROR_INITIALIZATION_FAILED;
    if (surface_is_remote(ci->surface))
        return tt_vk_special_vkCreateSwapchainKHR(dev, ci, a, out);
    const bool dcomp_blend = surface_blends(ci->surface);
    bool blend = dcomp_blend, blt = false;
    if (!blend) {
        HWND h = surface_hwnd(ci->surface);
        if (h && hwnd_is_blt(h)) {
            blt = true;
            tt_window *w = tt_window_get(h);
            if (w && tt_window_glass(w) != 0) blend = true;
        }
    }
    if (blend) {
        VkSurfaceCapabilitiesKHR caps = {};
        dev_ref d = dev_of(dev);
        VkResult cr = VK_ERROR_INITIALIZATION_FAILED;
        if (d) { vk_nosuspend ns; cr = __atomic_load_n(&tt_real_vkGetPhysicalDeviceSurfaceCapabilitiesKHR, __ATOMIC_ACQUIRE)(d->pd, ci->surface, &caps); }
        blend = cr == VK_SUCCESS && (caps.supportedCompositeAlpha & VK_COMPOSITE_ALPHA_PRE_MULTIPLIED_BIT_KHR);
    }
    VkSwapchainKHR old_shadow = VK_NULL_HANDLE;
    if (rswap_ref old = rswap_of(ci->oldSwapchain, dev)) old_shadow = old->shadow;
    const void *caller = __builtin_return_address(0);
    if (old_shadow) {
        VkSwapchainCreateInfoKHR c = *ci;
        c.oldSwapchain = old_shadow;
        return wsi_create_swapchain(dev, &c, out, caller, blend, blt, dcomp_blend);
    }
    return wsi_create_swapchain(dev, ci, out, caller, blend, blt, dcomp_blend);
}

static void vk_host_destroy_swapchain(VkDevice dev, VkSwapchainKHR s, const VkAllocationCallbacks *a)
{
    if (__builtin_expect(__atomic_load_n(&nremote, __ATOMIC_ACQUIRE) != 0, 0) && s) {
        tt_vk_special_vkDestroySwapchainKHR(dev, s, a);
        return;
    }
    if (dev != VK_NULL_HANDLE) wsi_destroy_swapchain(dev, s);
}

static VkResult vk_host_acquire_next_image(VkDevice dev, VkSwapchainKHR s, uint64_t timeout, VkSemaphore sem, VkFence fence, uint32_t *idx)
{
    if (!idx) return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (__builtin_expect(tt_wl_vulkan_any_dead(), 0) && wsi_window_gone(&s, 1, dev, true)) return VK_ERROR_SURFACE_LOST_KHR;
    if (__builtin_expect(__atomic_load_n(&nremote, __ATOMIC_ACQUIRE) != 0, 0)) {
        if (rswap_ref r = rswap_of(s, dev)) return remote_acquire(r.get(), dev, timeout, sem, fence, idx);
    }
    VkResult res = wsi_local_acquire(dev, s, timeout, sem, fence, NULL, idx);
    if (res == VK_SUCCESS && wsi_extent_suboptimal(s, dev, timeout > 0)) res = VK_SUBOPTIMAL_KHR;
    return wsi_acquire_result("vkAcquireNextImageKHR", res);
}

static VkResult vk_host_acquire_next_image2(VkDevice dev, const VkAcquireNextImageInfoKHR *ai, uint32_t *idx)
{
    if (!ai || !idx) return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (__builtin_expect(tt_wl_vulkan_any_dead(), 0) && wsi_window_gone(&ai->swapchain, 1, dev, true)) return VK_ERROR_SURFACE_LOST_KHR;
    if (__builtin_expect(__atomic_load_n(&nremote, __ATOMIC_ACQUIRE) != 0, 0)) {
        if (rswap_ref r = rswap_of(ai->swapchain, dev)) return remote_acquire(r.get(), dev, ai->timeout, ai->semaphore, ai->fence, idx);
    }
    VkResult res = wsi_local_acquire(dev, ai->swapchain, ai->timeout, ai->semaphore, ai->fence, ai, idx);
    if (res == VK_SUCCESS && wsi_extent_suboptimal(ai->swapchain, dev, ai->timeout > 0)) res = VK_SUBOPTIMAL_KHR;
    return wsi_acquire_result("vkAcquireNextImage2KHR", res);
}

static VkResult vk_host_queue_present(VkQueue q, const VkPresentInfoKHR *pi)
{
    if (!pi) return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (__builtin_expect(tt_wl_vulkan_any_dead(), 0) && wsi_window_gone(pi->pSwapchains, pi->swapchainCount))
        return wsi_lost_present(q, pi);
    wsi_present_check(pi, *pi);
    if (__builtin_expect(__atomic_load_n(&tt_gamma_on, __ATOMIC_ACQUIRE), 0)) return wsi_gamma_present(q, *pi);
    return wsi_queue_present(q, pi, *pi);
}

static VkResult vk_host_get_swapchain_time_domains(VkDevice dev, VkSwapchainKHR s, VkSwapchainTimeDomainPropertiesEXT *props, uint64_t *counter)
{
    if (__builtin_expect(__atomic_load_n(&nremote, __ATOMIC_ACQUIRE) != 0, 0) && rswap_of(s, dev))
        return tt_vk_special_vkGetSwapchainTimeDomainPropertiesEXT(dev, s, props, counter);
    return wsi_swapchain_time_domains(dev, s, props, counter);
}

static VkResult vk_host_get_past_presentation_timing(VkDevice dev, const VkPastPresentationTimingInfoEXT *info, VkPastPresentationTimingPropertiesEXT *props)
{
    if (__builtin_expect(__atomic_load_n(&nremote, __ATOMIC_ACQUIRE) != 0, 0) && info && rswap_of(info->swapchain, dev))
        return tt_vk_special_vkGetPastPresentationTimingEXT(dev, info, props);
    PFN_vkGetPastPresentationTimingEXT fn = __atomic_load_n(&tt_real_vkGetPastPresentationTimingEXT, __ATOMIC_ACQUIRE);
    if (!fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
    VkResult res;
    { vk_nosuspend ns; res = fn(dev, info, props); }
    if ((res == VK_SUCCESS || res == VK_INCOMPLETE) && props && props->pPresentationTimings && props->presentationTimingCount > 0) {
        bool saw_rel = info ? wsi_swapchain_saw_rel(info->swapchain, dev) : false;
        bool have_mono_bias = false, have_raw_bias = false;
        int64_t mono_bias = 0, raw_bias = 0;
        for (uint32_t i = 0; i < props->presentationTimingCount; i++) {
            VkPastPresentationTimingEXT &item = props->pPresentationTimings[i];
            if (item.timeDomain == VK_TIME_DOMAIN_CLOCK_MONOTONIC_KHR ||
                item.timeDomain == VK_TIME_DOMAIN_CLOCK_MONOTONIC_RAW_KHR) {
                int64_t bias;
                if (item.timeDomain == VK_TIME_DOMAIN_CLOCK_MONOTONIC_RAW_KHR) {
                    if (!have_raw_bias) { raw_bias = vk_boottime_minus_mono_raw_ns(); have_raw_bias = true; }
                    bias = raw_bias;
                } else {
                    if (!have_mono_bias) { mono_bias = tt_suspend_bias_ns(); have_mono_bias = true; }
                    bias = mono_bias;
                }
                item.timeDomain = VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR;
                if (item.targetTime && !(saw_rel && item.targetTime < 10000000000ull))
                    item.targetTime = vk_ns_bias_to_qpc(item.targetTime, bias);
                if (item.pPresentStages) {
                    for (uint32_t j = 0; j < item.presentStageCount; j++)
                        if (item.pPresentStages[j].time)
                            item.pPresentStages[j].time = vk_ns_bias_to_qpc(item.pPresentStages[j].time, bias);
                }
            }
        }
    }
    return wsi_result("vkGetPastPresentationTimingEXT", res);
}

static VkResult vk_host_get_swapchain_images(VkDevice dev, VkSwapchainKHR s, uint32_t *n, VkImage *out)
{
    if (__builtin_expect(__atomic_load_n(&nremote, __ATOMIC_ACQUIRE) != 0, 0) && rswap_of(s, dev))
        return tt_vk_special_vkGetSwapchainImagesKHR(dev, s, n, out);
    PFN_vkGetSwapchainImagesKHR fn = __atomic_load_n(&tt_real_vkGetSwapchainImagesKHR, __ATOMIC_ACQUIRE);
    if (!fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
    vk_nosuspend ns;
    return fn(dev, s, n, out);
}

static VkResult vk_host_release_swapchain_images_khr(VkDevice dev, const VkReleaseSwapchainImagesInfoKHR *ri)
{
    if (__builtin_expect(__atomic_load_n(&nremote, __ATOMIC_ACQUIRE) != 0, 0) && ri && rswap_of(ri->swapchain, dev))
        return tt_vk_special_vkReleaseSwapchainImagesKHR(dev, ri);
    PFN_vkReleaseSwapchainImagesKHR fn = __atomic_load_n(&tt_real_vkReleaseSwapchainImagesKHR, __ATOMIC_ACQUIRE);
    if (!fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
    vk_nosuspend ns;
    return fn(dev, ri);
}

static VkResult vk_host_release_swapchain_images_ext(VkDevice dev, const VkReleaseSwapchainImagesInfoKHR *ri)
{
    if (__builtin_expect(__atomic_load_n(&nremote, __ATOMIC_ACQUIRE) != 0, 0) && ri && rswap_of(ri->swapchain, dev))
        return tt_vk_special_vkReleaseSwapchainImagesEXT(dev, ri);
    PFN_vkReleaseSwapchainImagesKHR fn = __atomic_load_n(&tt_real_vkReleaseSwapchainImagesEXT, __ATOMIC_ACQUIRE);
    if (!fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
    vk_nosuspend ns;
    return fn(dev, ri);
}

static VkResult vk_host_wait_for_present(VkDevice dev, VkSwapchainKHR s, uint64_t id, uint64_t timeout)
{
    if (__builtin_expect(tt_wl_vulkan_any_dead(), 0) && wsi_window_gone(&s, 1, dev)) return VK_ERROR_SURFACE_LOST_KHR;
    if (__builtin_expect(__atomic_load_n(&nremote, __ATOMIC_ACQUIRE) != 0, 0)) {
        if (rswap_ref r = rswap_of(s, dev)) return wsi_wait_result("vkWaitForPresentKHR", remote_wait_present(r.get(), id, timeout));
    }
    return wsi_wait_result("vkWaitForPresentKHR", wsi_local_wait_present_sysv(dev, s, id, timeout, NULL));
}

static VkResult vk_host_wait_for_present2(VkDevice dev, VkSwapchainKHR s, const VkPresentWait2InfoKHR *wi)
{
    if (__builtin_expect(tt_wl_vulkan_any_dead(), 0) && wsi_window_gone(&s, 1, dev)) return VK_ERROR_SURFACE_LOST_KHR;
    if (__builtin_expect(__atomic_load_n(&nremote, __ATOMIC_ACQUIRE) != 0, 0)) {
        if (rswap_ref r = rswap_of(s, dev))
            return !wi ? VK_SUCCESS : wsi_wait_result("vkWaitForPresent2KHR", remote_wait_present(r.get(), wi->presentId, wi->timeout));
    }
    if (!wi) {
        PFN_vkWaitForPresent2KHR fn = __atomic_load_n(&tt_real_vkWaitForPresent2KHR, __ATOMIC_ACQUIRE);
        if (!fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
        vk_nosuspend ns;
        return wsi_wait_result("vkWaitForPresent2KHR", fn(dev, s, wi));
    }
    return wsi_wait_result("vkWaitForPresent2KHR", wsi_local_wait_present_sysv(dev, s, 0, wi->timeout, wi));
}

static VkResult vk_host_get_swapchain_status(VkDevice dev, VkSwapchainKHR s)
{
    if (__builtin_expect(tt_wl_vulkan_any_dead(), 0) && wsi_window_gone(&s, 1, dev)) return VK_ERROR_SURFACE_LOST_KHR;
    if (__builtin_expect(__atomic_load_n(&nremote, __ATOMIC_ACQUIRE) != 0, 0) && rswap_of(s, dev))
        return tt_vk_special_vkGetSwapchainStatusKHR(dev, s);
    PFN_vkGetSwapchainStatusKHR fn = __atomic_load_n(&tt_real_vkGetSwapchainStatusKHR, __ATOMIC_ACQUIRE);
    if (!fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
    VkResult res;
    { vk_nosuspend ns; res = fn(dev, s); }
    if (res == VK_SUCCESS && wsi_extent_suboptimal(s, dev)) res = VK_SUBOPTIMAL_KHR;
    return wsi_result("vkGetSwapchainStatusKHR", res);
}

static VkResult vk_host_set_swapchain_present_timing_queue_size(VkDevice dev, VkSwapchainKHR s, uint32_t size)
{
    if (__builtin_expect(__atomic_load_n(&nremote, __ATOMIC_ACQUIRE) != 0, 0) && rswap_of(s, dev))
        return tt_vk_special_vkSetSwapchainPresentTimingQueueSizeEXT(dev, s, size);
    PFN_vkSetSwapchainPresentTimingQueueSizeEXT fn = __atomic_load_n(&tt_real_vkSetSwapchainPresentTimingQueueSizeEXT, __ATOMIC_ACQUIRE);
    if (!fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
    vk_nosuspend ns;
    return wsi_result("vkSetSwapchainPresentTimingQueueSizeEXT", fn(dev, s, size));
}

static VkResult vk_host_get_swapchain_timing_properties(VkDevice dev, VkSwapchainKHR s, VkSwapchainTimingPropertiesEXT *props, uint64_t *counter)
{
    if (__builtin_expect(__atomic_load_n(&nremote, __ATOMIC_ACQUIRE) != 0, 0) && rswap_of(s, dev))
        return tt_vk_special_vkGetSwapchainTimingPropertiesEXT(dev, s, props, counter);
    if (!props) return VK_ERROR_OUT_OF_HOST_MEMORY;
    PFN_vkGetSwapchainTimingPropertiesEXT fn = __atomic_load_n(&tt_real_vkGetSwapchainTimingPropertiesEXT, __ATOMIC_ACQUIRE);
    if (!fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
    VkResult raw;
    { vk_nosuspend ns; raw = fn(dev, s, props, counter); }
    VkResult res = wsi_result("vkGetSwapchainTimingPropertiesEXT", raw);
    if (res == VK_SUCCESS && props->refreshDuration == 0) {
        tt_vblank_info vb = {};
        tt_vblank_query(vk_window_monitor(wsi_swapchain_hwnd(s, dev)), tt_vblank_now(), &vb);
        if (vb.period_ns > 0 && (props->refreshInterval == UINT64_MAX || vb.anchored))
            props->refreshDuration = (uint64_t)vb.period_ns;
    }
    return res;
}

static void vk_host_set_hdr_metadata(VkDevice dev, uint32_t count, const VkSwapchainKHR *scs, const VkHdrMetadataEXT *md)
{
    if (__builtin_expect(__atomic_load_n(&nremote, __ATOMIC_ACQUIRE) != 0, 0)) {
        tt_vk_special_vkSetHdrMetadataEXT(dev, count, scs, md);
        return;
    }
    PFN_vkSetHdrMetadataEXT fn = __atomic_load_n(&tt_real_vkSetHdrMetadataEXT, __ATOMIC_ACQUIRE);
    if (!dev || !fn || !count || !scs || !md) return;
    vk_nosuspend ns;
    fn(dev, count, scs, md);
}

static void vk_host_get_pd_props2(VkPhysicalDevice pd, VkPhysicalDeviceProperties2 *p)
{
    if (!p) return;
    PFN_vkGetPhysicalDeviceProperties2 fn = __atomic_load_n(&tt_real_vkGetPhysicalDeviceProperties2, __ATOMIC_ACQUIRE);
    if (!fn) return;
    { vk_nosuspend ns; fn(pd, p); }
    fix_device_luid(pd, p, fn);
}

static void vk_host_get_pd_props2_khr(VkPhysicalDevice pd, VkPhysicalDeviceProperties2 *p)
{
    if (!p) return;
    PFN_vkGetPhysicalDeviceProperties2KHR fn = __atomic_load_n(&tt_real_vkGetPhysicalDeviceProperties2KHR, __ATOMIC_ACQUIRE);
    if (!fn) return;
    { vk_nosuspend ns; fn(pd, p); }
    fix_device_luid(pd, p, fn);
}

static VkResult vk_host_get_pd_surface_support(VkPhysicalDevice pd, uint32_t qf, VkSurfaceKHR s, VkBool32 *sup)
{
    if (!sup) return VK_ERROR_OUT_OF_HOST_MEMORY;
    PFN_vkGetPhysicalDeviceSurfaceSupportKHR fn = __atomic_load_n(&tt_real_vkGetPhysicalDeviceSurfaceSupportKHR, __ATOMIC_ACQUIRE);
    if (!fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
    VkResult r;
    { vk_nosuspend ns; r = fn(pd, qf, s, sup); }
    if (r == VK_SUCCESS && *sup && surface_is_wayland(s))
        *sup = tt_vkGetPhysicalDeviceWin32PresentationSupportKHR(pd, qf);
    return r;
}

static VkResult vk_host_calibrateable_domains_khr(VkPhysicalDevice pd, uint32_t *count, VkTimeDomainKHR *out)
{ return calibrateable_domains_impl<true>(__atomic_load_n(&tt_real_vkGetPhysicalDeviceCalibrateableTimeDomainsKHR, __ATOMIC_ACQUIRE), pd, count, out); }

static VkResult vk_host_calibrateable_domains_ext(VkPhysicalDevice pd, uint32_t *count, VkTimeDomainKHR *out)
{ return calibrateable_domains_impl<true>(__atomic_load_n(&tt_real_vkGetPhysicalDeviceCalibrateableTimeDomainsEXT, __ATOMIC_ACQUIRE), pd, count, out); }

static VkResult vk_host_calibrated_timestamps_khr(VkDevice dev, uint32_t n, const VkCalibratedTimestampInfoKHR *info, uint64_t *ts, uint64_t *dev_max)
{ return calibrated_timestamps_impl<true>(__atomic_load_n(&tt_real_vkGetCalibratedTimestampsKHR, __ATOMIC_ACQUIRE), dev, n, info, ts, dev_max); }

static VkResult vk_host_calibrated_timestamps_ext(VkDevice dev, uint32_t n, const VkCalibratedTimestampInfoKHR *info, uint64_t *ts, uint64_t *dev_max)
{ return calibrated_timestamps_impl<true>(__atomic_load_n(&tt_real_vkGetCalibratedTimestampsEXT, __ATOMIC_ACQUIRE), dev, n, info, ts, dev_max); }

/* Record an intercepted device command pointer into tt_real_vk* / dev_fns (mirroring tt_vk_special_vkGetDeviceProcAddr)
 * so wrappers never observe a NULL/stale tt_real_vk* for newer device extensions or multi-ICD devices. */
static void vk_host_record_dev_fn(VkDevice dev, const char *name, void *host)
{
    const tt_vk_func *f = find_func(name);
    if (!f || !host) return;
    tt::SysvScopedLock l(vk_lock);
    int idx = (int)(f - tt_vk_funcs);
    void *disp = disp_of(idx);
    if (disp) {
        void *key = *(void *const *)dev;
        auto *df = dev_fns();
        bool updated = false;
        for (auto &e : *df) {
            if (e.key == key && e.idx == idx) { e.fn = host; updated = true; break; }
        }
        if (!updated && tt::try_vec_grow(*df, df->size() + 1)) df->push_back({ key, idx, host });
        dev_cache_set(idx, key, host);
        void *tramp = find_loader_trampoline(name);
        if (tramp) {
            dev_state[idx] = DEV_MULTI_TRAMP;
            vk_store_real_locked(idx, tramp);
        } else if (dev_state[idx] == DEV_INIT) {
            if (!multi_icd_process) {
                dev_direct_fn[idx] = host;
                dev_state[idx] = DEV_DIRECT;
                vk_store_real_locked(idx, host);
            } else {
                dev_downgrade_locked(idx);
            }
        } else if (dev_state[idx] == DEV_DIRECT && host != dev_direct_fn[idx]) {
            dev_downgrade_locked(idx);
        }
    } else {
        void *tramp = find_loader_trampoline(name);
        vk_store_real_locked(idx, tramp ? tramp : host);
    }
}

static PFN_vkVoidFunction vk_host_dev_intercept(const char *name)
{
    if (!strcmp(name, "vkDestroyDevice")) return (PFN_vkVoidFunction)vk_host_destroy_device;
    if (!strcmp(name, "vkCreateSwapchainKHR")) return (PFN_vkVoidFunction)vk_host_create_swapchain;
    if (!strcmp(name, "vkDestroySwapchainKHR")) return (PFN_vkVoidFunction)vk_host_destroy_swapchain;
    if (!strcmp(name, "vkGetSwapchainImagesKHR")) return (PFN_vkVoidFunction)vk_host_get_swapchain_images;
    if (!strcmp(name, "vkAcquireNextImageKHR")) return (PFN_vkVoidFunction)vk_host_acquire_next_image;
    if (!strcmp(name, "vkAcquireNextImage2KHR")) return (PFN_vkVoidFunction)vk_host_acquire_next_image2;
    if (!strcmp(name, "vkQueuePresentKHR")) return (PFN_vkVoidFunction)vk_host_queue_present;
    if (!strcmp(name, "vkReleaseSwapchainImagesKHR")) return (PFN_vkVoidFunction)vk_host_release_swapchain_images_khr;
    if (!strcmp(name, "vkReleaseSwapchainImagesEXT")) return (PFN_vkVoidFunction)vk_host_release_swapchain_images_ext;
    if (!strcmp(name, "vkWaitForPresentKHR")) return (PFN_vkVoidFunction)vk_host_wait_for_present;
    if (!strcmp(name, "vkWaitForPresent2KHR")) return (PFN_vkVoidFunction)vk_host_wait_for_present2;
    if (!strcmp(name, "vkGetSwapchainStatusKHR")) return (PFN_vkVoidFunction)vk_host_get_swapchain_status;
    if (!strcmp(name, "vkSetSwapchainPresentTimingQueueSizeEXT")) return (PFN_vkVoidFunction)vk_host_set_swapchain_present_timing_queue_size;
    if (!strcmp(name, "vkGetSwapchainTimingPropertiesEXT")) return (PFN_vkVoidFunction)vk_host_get_swapchain_timing_properties;
    if (!strcmp(name, "vkGetSwapchainTimeDomainPropertiesEXT")) return (PFN_vkVoidFunction)vk_host_get_swapchain_time_domains;
    if (!strcmp(name, "vkGetPastPresentationTimingEXT")) return (PFN_vkVoidFunction)vk_host_get_past_presentation_timing;
    if (!strcmp(name, "vkSetHdrMetadataEXT")) return (PFN_vkVoidFunction)vk_host_set_hdr_metadata;
    if (!strcmp(name, "vkGetCalibratedTimestampsKHR")) return (PFN_vkVoidFunction)vk_host_calibrated_timestamps_khr;
    if (!strcmp(name, "vkGetCalibratedTimestampsEXT")) return (PFN_vkVoidFunction)vk_host_calibrated_timestamps_ext;
    return NULL;
}

extern "C" PFN_vkVoidFunction tt_vk_host_gdpa(VkDevice dev, const char *name)
{
    if (!dev || !name || !vk_load()) return NULL;
    if (!strcmp(name, "vkGetDeviceProcAddr")) return (PFN_vkVoidFunction)tt_vk_host_gdpa;
    PFN_vkGetDeviceProcAddr real_gdpa = __atomic_load_n(&tt_real_vkGetDeviceProcAddr, __ATOMIC_ACQUIRE);
    if (!real_gdpa) return NULL;
    PFN_vkVoidFunction host = NULL;
    { vk_nosuspend ns; host = real_gdpa(dev, name); }
    if (!host) return NULL;
    if (PFN_vkVoidFunction w = vk_host_dev_intercept(name)) {
        vk_host_record_dev_fn(dev, name, (void *)host);
        return w;
    }
    return host;
}

extern "C" PFN_vkVoidFunction tt_vk_host_gipa(VkInstance inst, const char *name)
{
    if (!name) return NULL;
    if (!strcmp(name, "titania_hwnd_vrr_active")) return (PFN_vkVoidFunction)(void *)vk_host_hwnd_vrr_active;
    if (!strcmp(name, "titania_surface_vrr_active")) return (PFN_vkVoidFunction)(void *)vk_host_surface_vrr_active;
    if (!vk_load()) return NULL;
    if (!strcmp(name, "vkGetInstanceProcAddr")) return (PFN_vkVoidFunction)tt_vk_host_gipa;
    if (!strcmp(name, "vkCreateInstance")) return (PFN_vkVoidFunction)vk_host_create_instance;
    PFN_vkVoidFunction host = NULL;
    { vk_nosuspend ns; host = host_gipa(inst, name); }
    if (!host || !inst) return host;
    if (!strcmp(name, "vkGetDeviceProcAddr")) return (PFN_vkVoidFunction)tt_vk_host_gdpa;
    if (!strcmp(name, "vkDestroyInstance")) return (PFN_vkVoidFunction)vk_host_destroy_instance;
    if (!strcmp(name, "vkEnumeratePhysicalDevices")) return (PFN_vkVoidFunction)tt_wrap_vkEnumeratePhysicalDevices;
    if (!strcmp(name, "vkCreateDevice")) return (PFN_vkVoidFunction)vk_host_create_device;
    if (!strcmp(name, "vkDestroySurfaceKHR")) return (PFN_vkVoidFunction)vk_host_destroy_surface;
    if (!strcmp(name, "vkGetPhysicalDeviceProperties2")) return (PFN_vkVoidFunction)vk_host_get_pd_props2;
    if (!strcmp(name, "vkGetPhysicalDeviceProperties2KHR")) return (PFN_vkVoidFunction)vk_host_get_pd_props2_khr;
    if (!strcmp(name, "vkGetPhysicalDeviceSurfaceSupportKHR")) return (PFN_vkVoidFunction)vk_host_get_pd_surface_support;
    if (!strcmp(name, "vkGetPhysicalDeviceSurfaceCapabilitiesKHR")) return (PFN_vkVoidFunction)vk_host_get_surface_caps;
    if (!strcmp(name, "vkGetPhysicalDeviceSurfaceCapabilities2KHR")) return (PFN_vkVoidFunction)vk_host_get_surface_caps2;
    if (!strcmp(name, "vkGetPhysicalDeviceCalibrateableTimeDomainsKHR")) return (PFN_vkVoidFunction)vk_host_calibrateable_domains_khr;
    if (!strcmp(name, "vkGetPhysicalDeviceCalibrateableTimeDomainsEXT")) return (PFN_vkVoidFunction)vk_host_calibrateable_domains_ext;
    if (PFN_vkVoidFunction w = vk_host_dev_intercept(name)) return w;
    return host;
}

extern "C" void *tt_vk_guest_gipa_ptr(void)
{
    return (void *)tt_vk_vkGetInstanceProcAddr;
}

extern "C" VkResult tt_vk_host_create_hwnd_surface(VkInstance inst, void *hwnd_ptr, uint8_t d3d_kind, VkSurfaceKHR *out)
{
    if (!inst || !out) return VK_ERROR_INITIALIZATION_FAILED;
    if (!vk_load()) return VK_ERROR_INITIALIZATION_FAILED;
    HWND hwnd = (HWND)hwnd_ptr;
    tt_window *w = tt_window_get(hwnd);
    if ((!w && tt_xwin_owner(hwnd, NULL)) || (w && tt_xembed_host(hwnd))) {
        VkHeadlessSurfaceCreateInfoEXT ci = { VK_STRUCTURE_TYPE_HEADLESS_SURFACE_CREATE_INFO_EXT, NULL, 0 };
        PFN_vkCreateHeadlessSurfaceEXT f = (PFN_vkCreateHeadlessSurfaceEXT)host_gipa_live(inst, "vkCreateHeadlessSurfaceEXT");
        VkSurfaceKHR surf = VK_NULL_HANDLE;
        VkResult r = VK_ERROR_EXTENSION_NOT_PRESENT;
        if (f) { vk_nosuspend ns; r = f(inst, &ci, NULL, &surf); }
        if (r == VK_SUCCESS && !surface_map(surf, hwnd, NULL, NULL, true)) r = surface_table_full(inst, &surf);
        if (r == VK_SUCCESS) *out = surf;
        return r;
    }
    tt_window *top = vk_top_level(w);
    struct tt_wl_window *ww = (top && tt_wl_available()) ? __atomic_load_n(&top->wl, __ATOMIC_ACQUIRE) : NULL;
    void *display = NULL;
    bool is_child = w && top && w != top;
    struct tt_wl_child *child = NULL;
    if (ww && is_child) {
        if (kept_child && hwnd == keep_for) { child = kept_child; kept_child = NULL; tt_wl_child_reuse(child, ww, &display); }
        else child = tt_wl_child_create_wsi(ww, hwnd, &display);
    }
    void *wls = is_child ? (child ? tt_wl_child_surface(child) : NULL) : (ww ? tt_wl_vulkan_surface(ww, &display) : NULL);
    VkSurfaceKHR surf = VK_NULL_HANDLE;
    VkResult r = VK_ERROR_EXTENSION_NOT_PRESENT;
    if (wls) {
        VkWaylandSurfaceCreateInfoKHR ci = { VK_STRUCTURE_TYPE_WAYLAND_SURFACE_CREATE_INFO_KHR, NULL, 0, ((wl_display *)display), ((wl_surface *)wls) };
        PFN_vkCreateWaylandSurfaceKHR f = (PFN_vkCreateWaylandSurfaceKHR)host_gipa_live(inst, "vkCreateWaylandSurfaceKHR");
        if (f) { vk_nosuspend ns; r = f(inst, &ci, NULL, &surf); }
    } else {
        VkHeadlessSurfaceCreateInfoEXT ci = { VK_STRUCTURE_TYPE_HEADLESS_SURFACE_CREATE_INFO_EXT, NULL, 0 };
        PFN_vkCreateHeadlessSurfaceEXT f = (PFN_vkCreateHeadlessSurfaceEXT)host_gipa_live(inst, "vkCreateHeadlessSurfaceEXT");
        if (f) { vk_nosuspend ns; r = f(inst, &ci, NULL, &surf); }
    }
    uint8_t tag = d3d_kind ? d3d_kind : instance_d3d(inst);
    if (r == VK_SUCCESS && !surface_map(surf, hwnd, wls, ww, false, child, tag)) r = surface_table_full(inst, &surf);
    if (r == VK_SUCCESS) {
        *out = surf;
        if (wls) wsi_top_changed();
    } else {
        if (child) tt_wl_child_destroy(child);
        else if (wls) tt_wl_vulkan_surface_release(ww, wls);
    }
    return r;
}

/* Test hook (TITANIA_TEST_HOOKS=1): H67-WSI-01 swapchain create / present / oldSwapchain recreate /
 * last-swapchain destroy / device destroy transitions against a live VkSurfaceKHR. */
int tt_vk_test_h67_wsi(HWND hwnd, void *wls, bool (*step_fn)(void *ctx, int step), void *ctx)
{
    if (!hwnd || !wls || !step_fn) return 0;
    int bits = 0;
    static VkSwapchainKHR h67_next_sc;
    static VkResult h67_pres_rc;
    const VkDevice d1 = (VkDevice)(uintptr_t)0x67D1u;
    const VkQueue q1 = (VkQueue)(uintptr_t)0x67A1u;
    const VkSurfaceKHR surf = (VkSurfaceKHR)0x6751ull;
    auto mock_cs = +[](VkDevice, const VkSwapchainCreateInfoKHR *, const VkAllocationCallbacks *, VkSwapchainKHR *out) -> VkResult {
        *out = h67_next_sc;
        return VK_SUCCESS;
    };
    auto mock_dsc = +[](VkDevice, VkSwapchainKHR, const VkAllocationCallbacks *) {};
    auto mock_pres = +[](VkQueue, const VkPresentInfoKHR *) -> VkResult { return h67_pres_rc; };

    auto saved_cs = __atomic_exchange_n(&tt_real_vkCreateSwapchainKHR, mock_cs, __ATOMIC_ACQ_REL);
    auto saved_dsc = __atomic_exchange_n(&tt_real_vkDestroySwapchainKHR, mock_dsc, __ATOMIC_ACQ_REL);
    auto saved_pres = __atomic_exchange_n(&tt_real_vkQueuePresentKHR, mock_pres, __ATOMIC_ACQ_REL);
    surface_map(surf, hwnd, wls, NULL, false);

    VkSwapchainCreateInfoKHR ci = { VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR };
    ci.surface = surf;
    ci.imageExtent = { 1920, 1080 };
    ci.imageFormat = VK_FORMAT_B8G8R8A8_UNORM;
    ci.minImageCount = 2;
    ci.compositeAlpha = VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR;

    /* 0x010: create opaque swapchain -> pre-present GDI must NOT be suppressed */
    VkSwapchainKHR sc1 = VK_NULL_HANDLE;
    h67_next_sc = (VkSwapchainKHR)0x67C1ull;
    if (wsi_create_swapchain(d1, &ci, &sc1, NULL, false) == VK_SUCCESS && sc1 == h67_next_sc && step_fn(ctx, 0))
        bits |= 0x010;

    /* 0x020: failed first present leaves vk_presented=false (still no GDI blackout) */
    uint32_t img0 = 0;
    VkPresentInfoKHR pi = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR };
    pi.swapchainCount = 1;
    pi.pSwapchains = &sc1;
    pi.pImageIndices = &img0;
    h67_pres_rc = VK_ERROR_OUT_OF_DATE_KHR;
    if (local_queue_present(q1, &pi, &pi) == VK_ERROR_OUT_OF_DATE_KHR && step_fn(ctx, 1))
        bits |= 0x020;

    /* 0x040: successful first present enables opaque parent suppression (zero parent commits) */
    h67_pres_rc = VK_SUCCESS;
    VkResult pr2 = local_queue_present(q1, &pi, &pi);
    if ((pr2 == VK_SUCCESS || pr2 == VK_SUBOPTIMAL_KHR) && step_fn(ctx, 2))
        bits |= 0x040;

    /* 0x080: oldSwapchain recreate + destroy old swapchain preserves suppression with zero parent commits */
    VkSwapchainCreateInfoKHR ci2 = ci;
    ci2.oldSwapchain = sc1;
    VkSwapchainKHR sc2 = VK_NULL_HANDLE;
    h67_next_sc = (VkSwapchainKHR)0x67C2ull;
    if (wsi_create_swapchain(d1, &ci2, &sc2, NULL, false) == VK_SUCCESS && sc2 == h67_next_sc) {
        wsi_destroy_swapchain(d1, sc1);
        sc1 = VK_NULL_HANDLE;
        if (step_fn(ctx, 3)) bits |= 0x080;
    }

    /* 0x100: destroying last swapchain on live VkSurfaceKHR clears presented+opaque and flushes deferred GDI */
    if (sc2) { wsi_destroy_swapchain(d1, sc2); sc2 = VK_NULL_HANDLE; }
    if (step_fn(ctx, 4)) bits |= 0x100;

    /* 0x200: wsi_device_destroyed on live VkSurfaceKHR clears presented+opaque and flushes deferred GDI */
    VkSwapchainKHR sc3 = VK_NULL_HANDLE;
    h67_next_sc = (VkSwapchainKHR)0x67C3ull;
    if (wsi_create_swapchain(d1, &ci, &sc3, NULL, false) == VK_SUCCESS && sc3 == h67_next_sc) {
        pi.pSwapchains = &sc3;
        h67_pres_rc = VK_SUCCESS;
        VkResult pr3 = local_queue_present(q1, &pi, &pi);
        if ((pr3 == VK_SUCCESS || pr3 == VK_SUBOPTIMAL_KHR) && step_fn(ctx, 2)) {
            wsi_device_destroyed(d1);
            if (step_fn(ctx, 4)) bits |= 0x200;
        } else {
            wsi_device_destroyed(d1);
        }
    }

    /* 0x400: wsi_gamma_present with active gamma ramp + first present (mark == -1) + pResults must NOT hijack into wsi_unseen_present */
    VkSwapchainKHR sc4 = VK_NULL_HANDLE;
    h67_next_sc = (VkSwapchainKHR)0x67C4ull;
    int saved_gamma_on = __atomic_exchange_n(&tt_gamma_on, 1, __ATOMIC_ACQ_REL);
    if (wsi_create_swapchain(d1, &ci, &sc4, NULL, false) == VK_SUCCESS && sc4 == h67_next_sc) {
        VkResult pres_res = VK_SUCCESS;
        VkPresentInfoKHR pi4 = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR };
        pi4.swapchainCount = 1;
        pi4.pSwapchains = &sc4;
        pi4.pImageIndices = &img0;
        pi4.pResults = &pres_res;
        h67_pres_rc = VK_SUCCESS;
        VkResult pr4 = wsi_gamma_present(q1, pi4);
        if ((pr4 == VK_SUCCESS || pr4 == VK_SUBOPTIMAL_KHR) &&
            (pres_res == VK_SUCCESS || pres_res == VK_SUBOPTIMAL_KHR) &&
            step_fn(ctx, 2))
            bits |= 0x400;
        wsi_destroy_swapchain(d1, sc4);
    }
    __atomic_store_n(&tt_gamma_on, saved_gamma_on, __ATOMIC_RELEASE);

    if (sc1) wsi_destroy_swapchain(d1, sc1);
    void *uwls = NULL; struct tt_wl_window *uww = NULL; struct tt_wl_child *uchild = NULL;
    surface_unmap(surf, &uwls, &uww, &uchild);
    __atomic_store_n(&tt_real_vkCreateSwapchainKHR, saved_cs, __ATOMIC_RELEASE);
    __atomic_store_n(&tt_real_vkDestroySwapchainKHR, saved_dsc, __ATOMIC_RELEASE);
    __atomic_store_n(&tt_real_vkQueuePresentKHR, saved_pres, __ATOMIC_RELEASE);
    return bits;
}

/* Test hook (TITANIA_TEST_HOOKS=1): SJ-WSI-06 (vkGetSwapchainTimingPropertiesEXT VRR fallback guard)
 * and T-6 (vk_boottime_minus_mono_raw_ns max-span bracket rejection). */
int tt_vk_test_sj_wsi(HWND hwnd)
{
    int bits = 0;
    /* ---- SJ-WSI-06: test both tt_vk_special_vkGetSwapchainTimingPropertiesEXT and vk_host_get_swapchain_timing_properties */
    static uint64_t mock_dur, mock_iv;
    auto mock_gstp = +[](VkDevice, VkSwapchainKHR, VkSwapchainTimingPropertiesEXT *p, uint64_t *c) -> VkResult {
        p->refreshDuration = mock_dur;
        p->refreshInterval = mock_iv;
        if (c) *c = 7;
        return VK_SUCCESS;
    };
    auto saved_gstp = __atomic_exchange_n(&tt_real_vkGetSwapchainTimingPropertiesEXT, mock_gstp, __ATOMIC_ACQ_REL);
    const VkDevice d = (VkDevice)(uintptr_t)0x56D1u;
    const VkSwapchainKHR sc = (VkSwapchainKHR)0x56C1ull;
    (void)hwnd;

    /* Monitor 0 starts unanchored in headless tests (!vb.anchored): */
    tt_vblank_info vb0 = {};
    tt_vblank_query(0, tt_vblank_now(), &vb0);
    if (!vb0.anchored) {
        /* Case A: 0/0 + !anchored -> MUST NOT overwrite refreshDuration (prevents VRR misclassification) */
        mock_dur = 0; mock_iv = 0;
        VkSwapchainTimingPropertiesEXT p1 = { VK_STRUCTURE_TYPE_SWAPCHAIN_TIMING_PROPERTIES_EXT };
        VkSwapchainTimingPropertiesEXT p2 = { VK_STRUCTURE_TYPE_SWAPCHAIN_TIMING_PROPERTIES_EXT };
        uint64_t c1 = 0, c2 = 0;
        if (tt_vk_special_vkGetSwapchainTimingPropertiesEXT(d, sc, &p1, &c1) == VK_SUCCESS &&
            p1.refreshDuration == 0 && p1.refreshInterval == 0 &&
            vk_host_get_swapchain_timing_properties(d, sc, &p2, &c2) == VK_SUCCESS &&
            p2.refreshDuration == 0 && p2.refreshInterval == 0)
            bits |= 0x01;

        /* Case B: 0/UINT64_MAX + !anchored -> explicit VRR minimum refreshDuration populated */
        mock_dur = 0; mock_iv = UINT64_MAX;
        p1 = { VK_STRUCTURE_TYPE_SWAPCHAIN_TIMING_PROPERTIES_EXT };
        p2 = { VK_STRUCTURE_TYPE_SWAPCHAIN_TIMING_PROPERTIES_EXT };
        if (tt_vk_special_vkGetSwapchainTimingPropertiesEXT(d, sc, &p1, &c1) == VK_SUCCESS &&
            p1.refreshDuration == (uint64_t)vb0.period_ns && p1.refreshInterval == UINT64_MAX &&
            vk_host_get_swapchain_timing_properties(d, sc, &p2, &c2) == VK_SUCCESS &&
            p2.refreshDuration == (uint64_t)vb0.period_ns && p2.refreshInterval == UINT64_MAX)
            bits |= 0x02;

        /* Case C: driver returns non-zero refreshDuration -> untouched */
        mock_dur = 6060606ull; mock_iv = 0;
        p1 = { VK_STRUCTURE_TYPE_SWAPCHAIN_TIMING_PROPERTIES_EXT };
        p2 = { VK_STRUCTURE_TYPE_SWAPCHAIN_TIMING_PROPERTIES_EXT };
        if (tt_vk_special_vkGetSwapchainTimingPropertiesEXT(d, sc, &p1, &c1) == VK_SUCCESS &&
            p1.refreshDuration == 6060606ull &&
            vk_host_get_swapchain_timing_properties(d, sc, &p2, &c2) == VK_SUCCESS &&
            p2.refreshDuration == 6060606ull)
            bits |= 0x04;

        /* Case D: anchor monitor 0 via wp_presentation feedback (constant refresh), then 0/0 MUST populate period_ns */
        tt_monitor *m0 = tt_wl_monitor(0);
        if (m0) {
            tt_vblank_feedback(m0->output, tt_vblank_now(), 8333333LL, 1, true);
            tt_vblank_info vb1 = {};
            tt_vblank_query(0, tt_vblank_now(), &vb1);
            mock_dur = 0; mock_iv = 0;
            p1 = { VK_STRUCTURE_TYPE_SWAPCHAIN_TIMING_PROPERTIES_EXT };
            p2 = { VK_STRUCTURE_TYPE_SWAPCHAIN_TIMING_PROPERTIES_EXT };
            if (vb1.anchored &&
                tt_vk_special_vkGetSwapchainTimingPropertiesEXT(d, sc, &p1, &c1) == VK_SUCCESS &&
                p1.refreshDuration == (uint64_t)vb1.period_ns &&
                vk_host_get_swapchain_timing_properties(d, sc, &p2, &c2) == VK_SUCCESS &&
                p2.refreshDuration == (uint64_t)vb1.period_ns)
                bits |= 0x08;
        }
    }
    __atomic_store_n(&tt_real_vkGetSwapchainTimingPropertiesEXT, saved_gstp, __ATOMIC_RELEASE);

    /* ---- T-6: vk_boottime_minus_mono_raw_ns max-span bracket rejection ---- */
    static int64_t mock_off, mock_span;
    auto mock_meas = +[](int64_t *sp) -> int64_t { if (sp) *sp = mock_span; return mock_off; };
    vk_raw_bias_cache_t saved_cache = {};
    int64_t (*saved_hook)(int64_t *) = NULL;
    {
        tt::SysvScopedLock lk(vk_raw_bias_mu);
        saved_cache = vk_raw_bias_cache;
        vk_raw_bias_cache = {};
        saved_hook = vk_raw_measure_hook;
        vk_raw_measure_hook = mock_meas;
    }

    /* Bit 4 (0x10): cold cache + preempted >20us bracket returns best-effort without poisoning cache */
    mock_off = 55555555LL; mock_span = 80000LL;
    int64_t r0 = vk_boottime_minus_mono_raw_ns();
    if (r0 == 55555555LL && __atomic_load_n(&vk_raw_bias_cache.seq, __ATOMIC_ACQUIRE) == 0) bits |= 0x10;

    /* Bit 5 (0x20): clean bracket (<=20us) populates cache */
    mock_off = 12345678LL; mock_span = 500LL;
    int64_t r1 = vk_boottime_minus_mono_raw_ns();
    if (r1 == 12345678LL && __atomic_load_n(&vk_raw_bias_cache.seq, __ATOMIC_ACQUIRE) != 0) bits |= 0x20;

    /* Bit 6 (0x40): expire cache (>50ms), inject preempted bracket (>20us / >50us) -> rejects & keeps previous 12345678 */
    {
        tt::SysvScopedLock lk2(vk_raw_bias_mu);
        vk_raw_bias_cache.mono_ns -= 60000000LL;
    }
    mock_off = 99999999LL; mock_span = 120000LL;
    int64_t r2 = vk_boottime_minus_mono_raw_ns();
    if (r2 == 12345678LL) bits |= 0x40;

    /* Bit 7 (0x80): next clean bracket immediately updates cache to 12346000 */
    mock_off = 12346000LL; mock_span = 800LL;
    int64_t r3 = vk_boottime_minus_mono_raw_ns();
    if (r3 == 12346000LL) bits |= 0x80;

    {
        tt::SysvScopedLock lk3(vk_raw_bias_mu);
        vk_raw_measure_hook = saved_hook;
        vk_raw_bias_cache = saved_cache;
    }
    return bits;
}

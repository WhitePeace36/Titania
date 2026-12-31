#!/usr/bin/env python3
"""
Generate ms_abi -> SysV thunks for every Vulkan command in vulkan_core.h.

On x86-64, Vulkan structures have identical layout on Windows and Linux, so a thunk only has to
change the calling convention (and preserve xmm6-15, which GCC does for ms_abi functions).
Allocation callbacks are dropped (they would be ms_abi function pointers called by the
host driver). Commands that need translation are listed in SPECIAL and implemented by hand in
src/vulkan.c.

usage: gen_vulkan.py /usr/include/vulkan/vulkan_core.h out.c
"""
import re
import sys

SPECIAL = {
    "vkGetInstanceProcAddr", "vkGetDeviceProcAddr", "vkCreateInstance", "vkDestroyInstance",
    "vkEnumerateInstanceExtensionProperties", "vkEnumerateDeviceExtensionProperties",
    "vkGetPhysicalDeviceSurfaceCapabilitiesKHR", "vkGetPhysicalDeviceSurfaceCapabilities2KHR",
    "vkGetPhysicalDeviceSurfaceFormatsKHR", "vkGetPhysicalDeviceSurfaceFormats2KHR",
    "vkGetPhysicalDevicePresentRectanglesKHR",
    "vkGetPhysicalDeviceProperties2", "vkGetPhysicalDeviceProperties2KHR",
    "vkDestroySurfaceKHR", "vkGetPhysicalDeviceSurfaceSupportKHR", "vkCreateDebugUtilsMessengerEXT", "vkDestroyDebugUtilsMessengerEXT",
    "vkCreateDebugReportCallbackEXT", "vkDestroyDebugReportCallbackEXT", "vkCreateDevice",
    "vkEnumerateInstanceLayerProperties", "vkEnumerateDeviceLayerProperties", "vkEnumerateInstanceVersion",
    # the QPC time domain (vulkan.cpp)
    "vkGetPhysicalDeviceCalibrateableTimeDomainsKHR", "vkGetPhysicalDeviceCalibrateableTimeDomainsEXT",
    "vkGetCalibratedTimestampsKHR", "vkGetCalibratedTimestampsEXT",
    # swapchains on another process's window (vulkan.cpp, 64-bit only) and WSI diagnostics
    "vkCreateSwapchainKHR", "vkDestroySwapchainKHR", "vkGetSwapchainImagesKHR", "vkAcquireNextImageKHR", "vkAcquireNextImage2KHR",
    "vkQueuePresentKHR", "vkWaitForPresentKHR", "vkWaitForPresent2KHR", "vkGetSwapchainStatusKHR", "vkDestroyDevice",
    "vkReleaseSwapchainImagesKHR", "vkReleaseSwapchainImagesEXT", "vkSetHdrMetadataEXT",
    "vkSetSwapchainPresentTimingQueueSizeEXT", "vkGetSwapchainTimingPropertiesEXT",
    "vkGetSwapchainTimeDomainPropertiesEXT", "vkGetPastPresentationTimingEXT",
    # VK_KHR_external_{memory,semaphore,fence}_win32, VK_{KHR,NV}_win32_keyed_mutex, VK_NV_external_memory_win32
    "vkGetPhysicalDeviceImageFormatProperties2", "vkGetPhysicalDeviceImageFormatProperties2KHR",
    "vkGetPhysicalDeviceExternalBufferProperties", "vkGetPhysicalDeviceExternalBufferPropertiesKHR",
    "vkGetPhysicalDeviceExternalSemaphoreProperties", "vkGetPhysicalDeviceExternalSemaphorePropertiesKHR",
    "vkGetPhysicalDeviceExternalFenceProperties", "vkGetPhysicalDeviceExternalFencePropertiesKHR",
    "vkGetPhysicalDeviceExternalImageFormatPropertiesNV",
    "vkCreateImage", "vkCreateBuffer", "vkAllocateMemory", "vkFreeMemory",
    "vkCreateSemaphore", "vkDestroySemaphore", "vkCreateFence", "vkDestroyFence",
    "vkQueueSubmit", "vkQueueSubmit2", "vkQueueSubmit2KHR",
}
GLOBAL = {"vkCreateInstance", "vkEnumerateInstanceExtensionProperties",
          "vkEnumerateInstanceLayerProperties", "vkEnumerateInstanceVersion", "vkGetInstanceProcAddr"}
# Blocking wait commands must remain suspendable so SuspendThread does not stall on waiting threads.
BLOCKING = {
    "vkQueueWaitIdle", "vkDeviceWaitIdle",
    "vkWaitForFences", "vkWaitSemaphores", "vkWaitSemaphoresKHR",
    "vkAcquireNextImageKHR", "vkAcquireNextImage2KHR",
    "vkWaitForPresentKHR", "vkWaitForPresent2KHR",
    "vkAcquireProfilingLockKHR",
}
# SPECIAL commands that contain internal blocking waits (keyed mutex / remote swapchain poll) and
# guard their own non-blocking host driver calls with tt_nosuspend directly.
SPECIAL_SELF_NS = {
    "vkAllocateMemory", "vkDestroyDevice", "vkDestroySurfaceKHR",
    "vkQueueSubmit", "vkQueueSubmit2", "vkQueueSubmit2KHR",
    "vkQueuePresentKHR", "vkCreateSwapchainKHR", "vkDestroySwapchainKHR",
    "vkGetSwapchainStatusKHR", "vkGetSwapchainTimingPropertiesEXT",
    "vkGetSwapchainTimeDomainPropertiesEXT", "vkGetPastPresentationTimingEXT",
}

def main():
    src = open(sys.argv[1]).read()
    protos = set(re.findall(r'VKAPI_CALL\s+(vk\w+)\s*\(', src))
    pat = re.compile(r'typedef\s+([\w\s\*]+?)\s*\(VKAPI_PTR \*PFN_(vk\w+)\)\((.*?)\);', re.S)
    cmds = []
    for ret, name, params in pat.findall(src):
        if name not in protos:
            continue
        params = " ".join(params.split())
        plist = [] if params in ("", "void") else [p.strip() for p in params.split(",")]
        args = []
        for p in plist:
            m = re.match(r'(.*?)\b(\w+)\s*(\[\w*\])?$', p)
            if not m:
                raise SystemExit(f"cannot parse parameter '{p}' of {name}")
            args.append((p, m.group(2), "VkAllocationCallbacks" in p))
        first = plist[0].split()[0] if plist else ""
        level = 0 if name in GLOBAL else 1 if first in ("VkInstance", "VkPhysicalDevice") else 2
        cmds.append((ret.strip(), name, args, level))

    # Complete sType -> sizeof(struct) table for x86-64 pNext cloning (sorted by numeric VkStructureType)
    stype_enum = re.search(r'typedef enum VkStructureType \{(.*?)\}', src, re.S)
    stype_by_norm = {}
    for em in re.finditer(r'VK_STRUCTURE_TYPE_(\w+)\s*=\s*(-?\d+)', stype_enum.group(1)):
        stype_by_norm.setdefault(em.group(1).replace("_", "").lower(), ("VK_STRUCTURE_TYPE_" + em.group(1), int(em.group(2))))
    stype_map = {}
    for sm in re.finditer(r'typedef\s+struct\s+(Vk\w+)\s*\{\s*VkStructureType\s+sType\s*;', src, re.S):
        sname = sm.group(1)
        if sname in ("VkBaseInStructure", "VkBaseOutStructure"):
            continue
        st = stype_by_norm.get(sname[2:].lower())
        if st:
            stype_map.setdefault(st[1], (st[0], sname))
    stype_entries = [stype_map[k] for k in sorted(stype_map)]

    o = []
    o.append("/* generated by gen/gen_vulkan.py from %s - do not edit */" % sys.argv[1])
    o.append("#define VKT_WINAPI __attribute__((ms_abi))")
    o.append("static void *tt_vk_dev_dispatch(void *handle, int idx);")
    o.append("typedef struct { int32_t stype; uint32_t size; } tt_vk_stype_size;")
    o.append("static const tt_vk_stype_size tt_vk_stype_sizes[] = {")
    for st_enum, sname in stype_entries:
        o.append(f"    {{ (int32_t){st_enum}, (uint32_t)sizeof({sname}) }},")
    o.append("};")
    o.append(f"#define TT_VK_NSTYPES {len(stype_entries)}")
    DEV_HANDLES = {"VkDevice", "VkQueue", "VkCommandBuffer", "VkExternalComputeQueueNV"}
    for idx, (ret, name, args, level) in enumerate(cmds):
        decl = ", ".join(a[0] for a in args) or "void"
        o.append(f"static PFN_{name} tt_real_{name};")
        guard = name not in BLOCKING and name not in SPECIAL_SELF_NS
        if name in SPECIAL:
            o.append(f"static VKT_WINAPI {ret} tt_vk_special_{name}({decl});")
            if guard:
                call_raw = ", ".join(a[1] for a in args)
                if ret == "void":
                    o.append(f"static VKT_WINAPI __attribute__((no_stack_protector)) void tt_vk_{name}({decl}) {{ tt_nosuspend_enter(); tt_vk_special_{name}({call_raw}); tt_nosuspend_leave(); }}")
                else:
                    o.append(f"static VKT_WINAPI __attribute__((no_stack_protector)) {ret} tt_vk_{name}({decl}) {{ tt_nosuspend_enter(); {ret} _r = tt_vk_special_{name}({call_raw}); tt_nosuspend_leave(); return _r; }}")
            continue
        call = ", ".join("NULL" if a[2] else a[1] for a in args)
        rv = "" if ret == "void" else "return "
        first_type = args[0][0].split()[0] if args else ""
        if level == 2 and first_type in DEV_HANDLES:
            call_raw = ", ".join(a[1] for a in args)
            o.append(f"static __attribute__((cold)) {ret} tt_vk_disp_{name}({decl}) {{ {rv}((PFN_{name})tt_vk_dev_dispatch((void *){args[0][1]}, {idx}))({call_raw}); }}")
        if guard:
            if ret == "void":
                o.append(f"static VKT_WINAPI void tt_vk_{name}({decl}) {{ tt_nosuspend_enter(); __atomic_load_n(&tt_real_{name}, __ATOMIC_ACQUIRE)({call}); tt_nosuspend_leave(); }}")
            else:
                o.append(f"static VKT_WINAPI {ret} tt_vk_{name}({decl}) {{ tt_nosuspend_enter(); {ret} _r = __atomic_load_n(&tt_real_{name}, __ATOMIC_ACQUIRE)({call}); tt_nosuspend_leave(); return _r; }}")
        else:
            o.append(f"static VKT_WINAPI {ret} tt_vk_{name}({decl}) {{ {rv}__atomic_load_n(&tt_real_{name}, __ATOMIC_ACQUIRE)({call}); }}")
    o.append("")
    o.append("typedef struct { const char *name; void *thunk; void **real; void *disp; int level; uint8_t has_dev_dispatch; } tt_vk_func;")
    o.append("static const tt_vk_func tt_vk_funcs[] = {")
    for ret, name, args, level in cmds:
        use_special_direct = name in SPECIAL and (name in BLOCKING or name in SPECIAL_SELF_NS)
        thunk = ("tt_vk_special_" if use_special_direct else "tt_vk_") + name
        first_type = args[0][0].split()[0] if args else ""
        has_dd = 1 if (level == 2 and name not in SPECIAL and first_type in DEV_HANDLES) else 0
        disp = f"(void *)tt_vk_disp_{name}" if has_dd else "NULL"
        o.append(f'    {{ "{name}", (void *){thunk}, (void **)&tt_real_{name}, {disp}, {level}, {has_dd} }},')
    o.append("};")
    o.append(f"#define TT_VK_NFUNCS {len(cmds)}")
    open(sys.argv[2], "w").write("\n".join(o) + "\n")
    print(f"gen_vulkan: {len(cmds)} commands ({sum(1 for c in cmds if c[1] in SPECIAL)} hand-written), {len(stype_entries)} sTypes")

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
Generate the 32-bit Vulkan bridge: stdcall thunks plus layout tables for struct conversion.

On i386, MSVC aligns 64-bit members (uint64_t, VkDeviceSize, VkDeviceAddress, VkFlags64,
non-dispatchable handles, double) to 8 bytes; the Linux i386 ABI aligns them to 4. Every struct
containing one (directly or nested) has a different layout on the two sides. This script computes
both layouts from the vendored headers and emits:

  - vk32_structs[]: per struct its Windows/host sizes, sType and a member program
    (COPY n bytes, INLINE struct x count, PTR to struct array with a count member, PPTR to an array
    of struct pointers, PNEXT chain, THUNK a pointer the thunk converts, ZERO a gap), interpreted by src/vulkan32.h at run time. Neighbours
    with the same shift are one COPY; check_entries proves that every host byte is written once;
  - one stdcall thunk per command (Windows' VKAPI_CALL on x86) that converts struct parameters
    in, calls the host function (or the hand-written special), and converts outputs back.

Array lengths follow the Vulkan naming convention: the nearest preceding uint32_t "...Count"
member or parameter (or a "uint32_t* p...Count" for output arrays). sTypes come from matching the
struct name against the VkStructureType enumerators.

usage: gen_vulkan32.py vulkan_core.h out.inc
"""
import os
import re
import sys
from collections import namedtuple

SPECIAL = {
    "vkGetInstanceProcAddr", "vkGetDeviceProcAddr", "vkCreateInstance", "vkDestroyInstance",
    "vkEnumerateInstanceExtensionProperties", "vkEnumerateDeviceExtensionProperties",
    "vkGetPhysicalDeviceSurfaceCapabilitiesKHR", "vkGetPhysicalDeviceSurfaceCapabilities2KHR",
    "vkGetPhysicalDeviceSurfaceFormatsKHR", "vkGetPhysicalDeviceSurfaceFormats2KHR",
    "vkGetPhysicalDevicePresentRectanglesKHR",
    "vkGetPhysicalDeviceProperties2", "vkGetPhysicalDeviceProperties2KHR",
    "vkDestroySurfaceKHR", "vkGetPhysicalDeviceSurfaceSupportKHR", "vkCreateDebugUtilsMessengerEXT", "vkDestroyDebugUtilsMessengerEXT",
    # swapchains on this process's windows (vulkan.cpp, bugs 266, 282) and WSI diagnostics
    "vkCreateSwapchainKHR", "vkDestroySwapchainKHR", "vkGetSwapchainImagesKHR", "vkAcquireNextImageKHR", "vkAcquireNextImage2KHR",
    "vkQueuePresentKHR", "vkWaitForPresentKHR", "vkWaitForPresent2KHR", "vkGetSwapchainStatusKHR",
    "vkReleaseSwapchainImagesKHR", "vkReleaseSwapchainImagesEXT", "vkSetHdrMetadataEXT",
    "vkSetSwapchainPresentTimingQueueSizeEXT", "vkGetSwapchainTimingPropertiesEXT",
    "vkGetSwapchainTimeDomainPropertiesEXT", "vkGetPastPresentationTimingEXT",
    "vkCreateDebugReportCallbackEXT", "vkDestroyDebugReportCallbackEXT", "vkCreateDevice", "vkDestroyDevice",
    "vkEnumerateInstanceLayerProperties", "vkEnumerateDeviceLayerProperties", "vkEnumerateInstanceVersion",
    # the QPC time domain (vulkan.cpp)
    "vkGetPhysicalDeviceCalibrateableTimeDomainsKHR", "vkGetPhysicalDeviceCalibrateableTimeDomainsEXT",
    "vkGetCalibratedTimestampsKHR", "vkGetCalibratedTimestampsEXT",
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
# array members whose count does not follow the naming convention
COUNT_EXCEPTIONS = {
    ("VkWriteDescriptorSet", "pImageInfo"): "descriptorCount",
    ("VkWriteDescriptorSet", "pBufferInfo"): "descriptorCount",
    ("VkWriteDescriptorSet", "pTexelBufferView"): "descriptorCount",
    ("VkAccelerationStructureBuildGeometryInfoKHR", "ppGeometries"): "geometryCount",
    ("VkIndirectExecutionSetShaderInfoEXT", "pSetLayoutInfos"): "shaderCount",
    ("VkSubpassDescription2", "pResolveAttachments"): "colorAttachmentCount",
}
# pointers to one structure although a count precedes them: an array whose count is not found stops the build
ONE = {("vkCmdDrawIndirectByteCount2EXT", "pCounterInfo"), ("vkGetAccelerationStructureBuildSizesKHR", "pSizeInfo"), ("vkGetDeviceFaultInfoEXT", "pFaultInfo")}
# arrays whose count is in another parameter or pointers handled by the thunk (kind VK32_THUNK)
BY_THUNK = {("VkDeviceFaultInfoEXT", "pAddressInfos"), ("VkCommandBufferBeginInfo", "pInheritanceInfo")}
# discriminated unions whose arms differ in Win/Linux i386 layout or reach converting structs:
# (parent_struct, union_member): (discriminator_member, [(enum_name, union_arm_member), ...])
TAGGED_UNIONS = {
    ("VkAccelerationStructureGeometryKHR", "geometry"): ("geometryType", [
        ("VK_GEOMETRY_TYPE_TRIANGLES_KHR", "triangles"),
        ("VK_GEOMETRY_TYPE_AABBS_KHR", "aabbs"),
        ("VK_GEOMETRY_TYPE_INSTANCES_KHR", "instances"),
    ]),
    ("VkDescriptorGetInfoEXT", "data"): ("type", [
        ("VK_DESCRIPTOR_TYPE_SAMPLER", "pSampler"),
        ("VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER", "pCombinedImageSampler"),
        ("VK_DESCRIPTOR_TYPE_INPUT_ATTACHMENT", "pInputAttachmentImage"),
        ("VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE", "pSampledImage"),
        ("VK_DESCRIPTOR_TYPE_STORAGE_IMAGE", "pStorageImage"),
        ("VK_DESCRIPTOR_TYPE_SAMPLE_WEIGHT_IMAGE_QCOM", "pSampledImage"),
        ("VK_DESCRIPTOR_TYPE_BLOCK_MATCH_IMAGE_QCOM", "pSampledImage"),
        ("VK_DESCRIPTOR_TYPE_UNIFORM_TEXEL_BUFFER", "pUniformTexelBuffer"),
        ("VK_DESCRIPTOR_TYPE_STORAGE_TEXEL_BUFFER", "pStorageTexelBuffer"),
        ("VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER", "pUniformBuffer"),
        ("VK_DESCRIPTOR_TYPE_STORAGE_BUFFER", "pStorageBuffer"),
        ("VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR", "accelerationStructure"),
        ("VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_NV", "accelerationStructure"),
        ("VK_DESCRIPTOR_TYPE_PARTITIONED_ACCELERATION_STRUCTURE_NV", "accelerationStructure"),
    ]),
    ("VkResourceDescriptorInfoEXT", "data"): ("type", [
        ("VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE", "pImage"),
        ("VK_DESCRIPTOR_TYPE_STORAGE_IMAGE", "pImage"),
        ("VK_DESCRIPTOR_TYPE_INPUT_ATTACHMENT", "pImage"),
        ("VK_DESCRIPTOR_TYPE_SAMPLE_WEIGHT_IMAGE_QCOM", "pImage"),
        ("VK_DESCRIPTOR_TYPE_BLOCK_MATCH_IMAGE_QCOM", "pImage"),
        ("VK_DESCRIPTOR_TYPE_UNIFORM_TEXEL_BUFFER", "pTexelBuffer"),
        ("VK_DESCRIPTOR_TYPE_STORAGE_TEXEL_BUFFER", "pTexelBuffer"),
        ("VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER", "pAddressRange"),
        ("VK_DESCRIPTOR_TYPE_STORAGE_BUFFER", "pAddressRange"),
        ("VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR", "pAddressRange"),
        ("VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_NV", "pAddressRange"),
        ("VK_DESCRIPTOR_TYPE_PARTITIONED_ACCELERATION_STRUCTURE_NV", "pAddressRange"),
        ("VK_DESCRIPTOR_TYPE_TENSOR_ARM", "pTensorARM"),
    ]),
    ("VkDescriptorSetAndBindingMappingEXT", "sourceData"): ("source", [
        ("VK_DESCRIPTOR_MAPPING_SOURCE_HEAP_WITH_CONSTANT_OFFSET_EXT", "constantOffset"),
        ("VK_DESCRIPTOR_MAPPING_SOURCE_HEAP_WITH_PUSH_INDEX_EXT", "pushIndex"),
        ("VK_DESCRIPTOR_MAPPING_SOURCE_HEAP_WITH_INDIRECT_INDEX_EXT", "indirectIndex"),
        ("VK_DESCRIPTOR_MAPPING_SOURCE_HEAP_WITH_INDIRECT_INDEX_ARRAY_EXT", "indirectIndexArray"),
        ("VK_DESCRIPTOR_MAPPING_SOURCE_RESOURCE_HEAP_DATA_EXT", "heapData"),
        ("VK_DESCRIPTOR_MAPPING_SOURCE_PUSH_DATA_EXT", "pushDataOffset"),
        ("VK_DESCRIPTOR_MAPPING_SOURCE_PUSH_ADDRESS_EXT", "pushAddressOffset"),
        ("VK_DESCRIPTOR_MAPPING_SOURCE_INDIRECT_ADDRESS_EXT", "indirectAddress"),
        ("VK_DESCRIPTOR_MAPPING_SOURCE_HEAP_WITH_SHADER_RECORD_INDEX_EXT", "shaderRecordIndex"),
        ("VK_DESCRIPTOR_MAPPING_SOURCE_SHADER_RECORD_DATA_EXT", "shaderRecordDataOffset"),
        ("VK_DESCRIPTOR_MAPPING_SOURCE_SHADER_RECORD_ADDRESS_EXT", "shaderRecordAddressOffset"),
    ]),
    ("VkIndirectExecutionSetCreateInfoEXT", "info"): ("type", [
        ("VK_INDIRECT_EXECUTION_SET_INFO_TYPE_PIPELINES_EXT", "pPipelineInfo"),
        ("VK_INDIRECT_EXECUTION_SET_INFO_TYPE_SHADER_OBJECTS_EXT", "pShaderInfo"),
    ]),
    ("VkClusterAccelerationStructureInputInfoNV", "opInput"): ("opType", [
        ("VK_CLUSTER_ACCELERATION_STRUCTURE_OP_TYPE_MOVE_OBJECTS_NV", "pMoveObjects"),
        ("VK_CLUSTER_ACCELERATION_STRUCTURE_OP_TYPE_BUILD_CLUSTERS_BOTTOM_LEVEL_NV", "pClustersBottomLevel"),
        ("VK_CLUSTER_ACCELERATION_STRUCTURE_OP_TYPE_BUILD_TRIANGLE_CLUSTER_NV", "pTriangleClusters"),
        ("VK_CLUSTER_ACCELERATION_STRUCTURE_OP_TYPE_BUILD_TRIANGLE_CLUSTER_TEMPLATE_NV", "pTriangleClusters"),
        ("VK_CLUSTER_ACCELERATION_STRUCTURE_OP_TYPE_INSTANTIATE_TRIANGLE_CLUSTER_NV", "pTriangleClusters"),
        ("VK_CLUSTER_ACCELERATION_STRUCTURE_OP_TYPE_GET_CLUSTER_TEMPLATE_INDICES_NV", "pTriangleClusters"),
    ]),
}
# members src/vulkan32.h decides about by their offset: never joined with neighbours
OWN_ENTRY = {
    ("VkWriteDescriptorSet", "pBufferInfo"), ("VkWriteDescriptorSet", "pTexelBufferView"),
    ("VkGraphicsPipelineCreateInfo", "stageCount"),
}
GLOBAL = {"vkCreateInstance", "vkEnumerateInstanceExtensionProperties",
          "vkEnumerateInstanceLayerProperties", "vkEnumerateInstanceVersion", "vkGetInstanceProcAddr"}
BLOCKING = {
    "vkQueueWaitIdle", "vkDeviceWaitIdle",
    "vkWaitForFences", "vkWaitSemaphores", "vkWaitSemaphoresKHR",
    "vkAcquireNextImageKHR", "vkAcquireNextImage2KHR",
    "vkWaitForPresentKHR", "vkWaitForPresent2KHR",
    "vkAcquireProfilingLockKHR",
}
SPECIAL_SELF_NS = {
    "vkAllocateMemory", "vkDestroyDevice", "vkDestroySurfaceKHR",
    "vkQueueSubmit", "vkQueueSubmit2", "vkQueueSubmit2KHR",
    "vkQueuePresentKHR", "vkCreateSwapchainKHR", "vkDestroySwapchainKHR",
    "vkGetSwapchainStatusKHR", "vkGetSwapchainTimingPropertiesEXT",
    "vkGetSwapchainTimeDomainPropertiesEXT", "vkGetPastPresentationTimingEXT",
}

BASE = {   # name: (size, win align, host align)
    "char": (1, 1, 1), "uint8_t": (1, 1, 1), "int8_t": (1, 1, 1),
    "uint16_t": (2, 2, 2), "int16_t": (2, 2, 2),
    "uint32_t": (4, 4, 4), "int32_t": (4, 4, 4), "float": (4, 4, 4), "int": (4, 4, 4), "unsigned": (4, 4, 4),
    "uint64_t": (8, 8, 4), "int64_t": (8, 8, 4), "double": (8, 8, 4),
    "size_t": (4, 4, 4), "void": (0, 1, 1),
}

def strip_comments(s):
    s = re.sub(r'/\*.*?\*/', '', s, flags=re.S)
    return re.sub(r'//[^\n]*', '', s)

class Struct:
    def __init__(self, name, union, members):
        self.name, self.union, self.members = name, union, members   # members: (type, ptr, name, dims, const, bits)
        self.layout = {}
        self.sidx = -1

# one step of a member program; n: bytes (INLINE: elements), hbytes: host bytes it writes, own: never joined
Entry = namedtuple("Entry", "kind woff hoff n cwoff choff aux hbytes own name")

def join_entries(members, hsize):
    """One COPY for neighbours with the same shift, and a ZERO for each alignment gap of the host's layout."""
    out, end = [], 0
    for e in members + [Entry("END", 0, hsize, 0, -1, -1, 0, 0, True, "")]:
        if e.hoff > end: out.append(Entry("VK32_ZERO", 0, end, e.hoff - end, -1, -1, 0, e.hoff - end, True, "gap"))
        p = out[-1] if out else e
        if p.kind == e.kind == "VK32_COPY" and not p.own and not e.own and (p.woff + p.n, p.hoff + p.n) == (e.woff, e.hoff):
            out[-1] = p._replace(n=p.n + e.n, hbytes=p.n + e.n, name=p.name.split("..")[0] + ".." + e.name)
        elif e.kind != "END": out.append(e)
        end = e.hoff + e.hbytes
    return out

def check_entries(struct, members, prog, hsize, wsize):
    """prog writes every host byte exactly once, each with what its member says (gaps: zero), and a count or
    discriminator before the entry that reads it there: src/vulkan32.h clears nothing beforehand."""
    def written(entries):
        m = {}
        for e in entries:
            if e.choff >= 0 and not all(isinstance(m.get(e.choff + b), int) for b in range(4)):
                raise RuntimeError(f"gen_vulkan32: {struct}.{e.name} reads host offset {e.choff} before it is copied")
            for b in range(e.hbytes):
                if e.hoff + b in m: raise RuntimeError(f"gen_vulkan32: {struct}: host byte {e.hoff + b} is written twice")
                m[e.hoff + b] = e.woff + b if e.kind in ("VK32_COPY", "VK32_BYTES") else "zero" if e.kind == "VK32_ZERO" else (e, b)
        return m
    want, got = written(members), written(prog)
    if set(got) != set(range(hsize)): raise RuntimeError(f"gen_vulkan32: {struct}: host bytes {sorted(set(got) ^ set(range(hsize)))} are missing or outside")
    for b in got:
        if got[b] != want.get(b, "zero"): raise RuntimeError(f"gen_vulkan32: {struct}: host byte {b} gets {got[b]}, not {want.get(b, 'zero')}")
    if hsize % 4 or wsize % 4: raise RuntimeError(f"gen_vulkan32: {struct}: {wsize} and {hsize} bytes are no whole 4-byte steps")
    for e in prog:
        if e.kind in ("VK32_COPY", "VK32_UNION") and e.n % 4: raise RuntimeError(f"gen_vulkan32: {struct}.{e.name}: {e.n} bytes are no whole 4-byte steps")
    for e in members:
        if e.own and e not in prog: raise RuntimeError(f"gen_vulkan32: {struct}.{e.name} lost its own entry")

def main():
    core = sys.argv[1]
    hdir = os.path.dirname(core)
    texts = [open(core).read()]
    vv = os.path.join(os.path.dirname(hdir), "vk_video")
    if os.path.isdir(vv):
        for f in sorted(os.listdir(vv)):
            if f.endswith(".h"): texts.append(open(os.path.join(vv, f)).read())
    src = strip_comments("\n".join(texts))

    consts = {m.group(1): int(m.group(2)) for m in re.finditer(r'#define\s+(\w+)\s+(\d+)U?\b', src)}
    handles = {m.group(2): m.group(1) == "VK_DEFINE_HANDLE" for m in re.finditer(r'(VK_DEFINE_HANDLE|VK_DEFINE_NON_DISPATCHABLE_HANDLE)\((\w+)\)', src)}
    enums = set()
    enum_vals = set()
    for m in re.finditer(r'typedef\s+enum\s+(\w+)\s*\{(.*?)\}\s*\w+\s*;', src, re.S):
        enums.add(m.group(1))
        for e in re.finditer(r'\b(VK_\w+)\s*=', m.group(2)):
            enum_vals.add(e.group(1))
    typedefs = {}
    for m in re.finditer(r'typedef\s+([\w ]+?)\s+(\w+)\s*;', src):
        t = m.group(1).replace("struct ", "").replace("union ", "").strip()
        typedefs[m.group(2)] = t
    pfns = set(m.group(1) for m in re.finditer(r'\(VKAPI_PTR \*(PFN_\w+)\)', src))
    structs = {}
    for m in re.finditer(r'typedef\s+(struct|union)\s+(\w+)\s*\{(.*?)\}\s*(\w+)\s*;', src, re.S):
        kind, name, body = m.group(1), m.group(4), m.group(3)
        members = []
        for decl in body.split(';'):
            d = " ".join(decl.split())
            if not d: continue
            bits = None
            mb = re.match(r'(.*?)\s*:\s*(\d+)$', d)
            if mb: d, bits = mb.group(1), int(mb.group(2))
            dims = [x for x in re.findall(r'\[(\w+)\]', d)]
            d = re.sub(r'\[\w+\]', '', d)
            mm = re.match(r'(.*?)(\w+)$', d)
            tpart, mname = mm.group(1).strip(), mm.group(2)
            const = tpart.startswith("const ")
            ptr = tpart.count('*')
            base = tpart.replace("const", "").replace("*", "").replace("struct", "").strip()
            members.append((base, ptr, mname, [consts.get(x, int(x) if x.isdigit() else None) for x in dims], const, bits))
        structs[name] = Struct(name, kind == "union", members)

    def resolve(t):
        seen = 0
        while t in typedefs and t not in structs and seen < 20: t = typedefs[t]; seen += 1
        return t

    def type_info(t, abi):   # (size, align) or None
        t = resolve(t)
        if t in BASE: s, wa, ha = BASE[t]; return (s, wa if abi == "win" else ha)
        if t in enums: return (4, 4)
        if t in handles: return (4, 4) if handles[t] else (8, 8 if abi == "win" else 4)
        if t in pfns or t.startswith("PFN_"): return (4, 4)
        if t in structs:
            l = layout(structs[t], abi)
            return (l[0], l[1]) if l else None
        return None

    def layout(st, abi):
        if abi in st.layout: return st.layout[abi]
        st.layout[abi] = None   # recursion guard
        off, align, size, offs = 0, 1, 0, []
        bitrun = 0
        for (base, ptr, name, dims, const, bits) in st.members:
            if bits is not None:   # bitfields share uint32_t units
                if bitrun == 0 or bitrun + bits > 32:
                    off = (off + 3) & ~3
                    offs.append((off, 4, 4)); off += 4; bitrun = 0; align = max(align, 4)
                else: offs.append(None)
                bitrun += bits
                continue
            bitrun = 0
            if ptr: s, a = 4, 4
            else:
                ti = type_info(base, abi)
                if ti is None or any(x is None for x in dims): st.layout[abi] = False; return False
                s, a = ti
            n = 1
            for x in dims: n *= x
            if st.union: offs.append((0, s * n, a)); size = max(size, s * n)
            else:
                off = (off + a - 1) & ~(a - 1)
                offs.append((off, s * n, a)); off += s * n
            align = max(align, a)
        total = size if st.union else off
        total = (total + align - 1) & ~(align - 1)
        st.layout[abi] = (total, align, offs)
        return st.layout[abi]

    for st in structs.values(): layout(st, "win"); layout(st, "host")
    ok = {n: st for n, st in structs.items() if st.layout["win"] and st.layout["host"]}

    stype_names = {}
    m = re.search(r'typedef enum VkStructureType \{(.*?)\}', src, re.S)
    for e in re.finditer(r'VK_STRUCTURE_TYPE_(\w+)\s*=\s*([\w\-]+)', m.group(1)):
        if e.group(2).lstrip('-').isdigit(): stype_names.setdefault(e.group(1).replace("_", "").lower(), "VK_STRUCTURE_TYPE_" + e.group(1))
    def stype_of(st):
        if not st.members or st.members[0][2] != "sType": return None
        return stype_names.get(st.name[2:].lower())

    # which structs need converting: different layout, or reachable differing data
    differs = {}
    def diff(n):
        if n in differs: return differs[n]
        differs[n] = False
        st = ok[n]
        w, h = st.layout["win"], st.layout["host"]
        d = w[0] != h[0] or any((a is None) != (b is None) or (a and b and a[0] != b[0]) for a, b in zip(w[2], h[2]))
        for (base, ptr, name, dims, const, bits) in st.members:
            t = resolve(base)
            if t in ok and t != n and not ptr and diff(t): d = True
        differs[n] = d
        return d
    needs = {}
    def need(n, stack=()):
        if n in needs: return needs[n]
        if n in stack: return False
        st = ok[n]
        if st.union:
            w, h = st.layout["win"], st.layout["host"]
            r = w[0] != h[0]
            for (base, ptr, name, dims, const, bits) in st.members:
                t = resolve(base)
                if t in ok and t != n and need(t, stack + (n,)): r = True
            needs[n] = r
            return r
        r = diff(n) or any(mm[2] == "pNext" for mm in st.members)
        for (base, ptr, name, dims, const, bits) in st.members:
            t = resolve(base)
            if t in ok and t != n and (ptr or True) and need(t, stack + (n,)): r = True
        needs[n] = r
        return r
    for n in ok: need(n)

    conv = [n for n in ok if not ok[n].union and needs[n]]
    for i, n in enumerate(conv): ok[n].sidx = i

    # Verify every union that differs in size or reaches a converting struct is covered by TAGGED_UNIONS
    converting_unions = {n for n, st in ok.items() if st.union and needs[n]}
    for n, st in ok.items():
        if st.union: continue
        for (base, ptr, name, dims, const, bits) in st.members:
            t = resolve(base)
            if t in converting_unions:
                if ptr or dims:
                    raise RuntimeError(f"gen_vulkan32: converting union {t} used as ptr/array in {n}.{name}")
                if (n, name) not in TAGGED_UNIONS:
                    raise RuntimeError(f"gen_vulkan32: unregistered converting union {t} in {n}.{name}")

    union_arms_code = []
    unions_code = []
    union_idx = {}
    arm_pos = 0
    for (parent, umem), (disc_name, arms) in TAGGED_UNIONS.items():
        if parent not in ok or ok[parent].union or not needs[parent]:
            raise RuntimeError(f"gen_vulkan32: invalid TAGGED_UNIONS parent {parent}")
        pst = ok[parent]
        pw, ph = pst.layout["win"], pst.layout["host"]
        uinfo = dinfo = None
        for i, (base, ptr, mname, dims, const, bits) in enumerate(pst.members):
            if mname == umem: uinfo = (resolve(base), ptr, dims, pw[2][i], ph[2][i])
            if mname == disc_name: dinfo = (resolve(base), ptr, dims, pw[2][i], ph[2][i])
        if not uinfo or uinfo[1] or uinfo[2] or uinfo[0] not in ok or not ok[uinfo[0]].union:
            raise RuntimeError(f"gen_vulkan32: {parent}.{umem} is not an inline union")
        if not dinfo or dinfo[1] or dinfo[2] or not dinfo[3] or not dinfo[4] or dinfo[3][1] != 4 or dinfo[4][1] != 4:
            raise RuntimeError(f"gen_vulkan32: {parent}.{disc_name} is not a 32-bit discriminator")
        uname = uinfo[0]
        ust = ok[uname]
        uw, uh = ust.layout["win"], ust.layout["host"]
        umembers = {mm[2]: (idx, mm) for idx, mm in enumerate(ust.members)}
        seen_enums, mapped_arms = set(), set()
        first_arm = arm_pos
        for enum_name, arm_name in arms:
            if enum_name not in enum_vals:
                raise RuntimeError(f"gen_vulkan32: unknown discriminator enum {enum_name} for {parent}.{umem}")
            if enum_name in seen_enums:
                raise RuntimeError(f"gen_vulkan32: duplicate discriminator {enum_name} for {parent}.{umem}")
            seen_enums.add(enum_name)
            if arm_name not in umembers:
                raise RuntimeError(f"gen_vulkan32: unknown union arm {uname}.{arm_name} for {parent}.{umem}")
            mapped_arms.add(arm_name)
            midx, (abase, aptr, aname, adims, aconst, abits) = umembers[arm_name]
            awo, aho = uw[2][midx], uh[2][midx]
            at = resolve(abase)
            if at in ok and needs[at]:
                if ok[at].union:
                    raise RuntimeError(f"gen_vulkan32: unsupported nested converting union {at} in {uname}.{arm_name}")
                if aptr >= 2:
                    raise RuntimeError(f"gen_vulkan32: unsupported multi-pointer converting arm {uname}.{arm_name} ({at}{'*' * aptr})")
                if adims:
                    raise RuntimeError(f"gen_vulkan32: unsupported array arm {uname}.{arm_name}")
                if ok[at].sidx < 0:
                    raise RuntimeError(f"gen_vulkan32: missing struct index for {at} in {uname}.{arm_name}")
                if aptr == 1:
                    kind = "VK32_PTR" if aconst else "VK32_OUTPTR"
                    union_arms_code.append(f"    {{ (int32_t){enum_name}, {kind}, 4, {ok[at].sidx} }},   /* {parent}.{umem}.{arm_name} ({at}*) */")
                else:
                    union_arms_code.append(f"    {{ (int32_t){enum_name}, VK32_INLINE, 1, {ok[at].sidx} }},   /* {parent}.{umem}.{arm_name} ({at}) */")
            else:
                if awo[1] != aho[1]:
                    raise RuntimeError(f"gen_vulkan32: size mismatch on raw union arm {uname}.{arm_name}: win={awo[1]} host={aho[1]}")
                if awo[1] % 4: raise RuntimeError(f"gen_vulkan32: raw union arm {uname}.{arm_name}: {awo[1]} bytes are no whole 4-byte steps")
                union_arms_code.append(f"    {{ (int32_t){enum_name}, VK32_COPY, {awo[1]}, 0 }},   /* {parent}.{umem}.{arm_name} */")
            arm_pos += 1
        for midx, (abase, aptr, aname, adims, aconst, abits) in enumerate(ust.members):
            if aname not in mapped_arms:
                raise RuntimeError(f"gen_vulkan32: unmapped union arm {uname}.{aname} in {parent}.{umem}")
        uidx = len(unions_code)
        unions_code.append(f"    {{ {first_arm}, {arm_pos - first_arm} }},   /* {parent}.{umem} ({uname}) */")
        union_idx[(parent, umem)] = (uidx, dinfo[3][0], dinfo[4][0])

    def proof(abi):
        """the compiler compares every layout above with its own; a bit field has no offsetof, its neighbours and the size tell"""
        for n, st in ok.items():
            size, _, offs = st.layout[abi]
            same = [f"sizeof({n}) == {size}"] + [f"offsetof({n}, {m[2]}) == {at[0]}" for m, at in zip(st.members, offs) if m[5] is None]
            yield f'{"_Static_assert" if abi == "win" else "static_assert"}({" && ".join(same)}, "gen_vulkan32.py lays out {n} differently");'
    o = ["/* generated by gen/gen_vulkan32.py - do not edit */"]
    o.append("#ifdef _WIN32   /* tests/test_vk32_layout_1440.c: the layouts of the program's side */")
    o.extend(proof("win"))
    o.append("#else")
    o.extend(proof("host"))
    o.append("#define VKT_WINAPI __attribute__((stdcall))")
    o.append("static void *tt_vk_dev_dispatch(void *handle, int idx);")
    o.append("static constexpr vk32_union_arm vk32_union_arms[] = {")
    o.extend(union_arms_code)
    o.append("    { 0, 0, 0, 0 }")
    o.append("};")
    o.append("static constexpr vk32_union vk32_unions[] = {")
    o.extend(unions_code)
    o.append("    { 0, 0 }")
    o.append("};")
    # member programs
    o.append("static constexpr vk32_member vk32_members[] = {")
    progs, pos, no_count, pnext_only = {}, 0, [], set()
    for n in conv:
        st = ok[n]
        members = []
        w, h = st.layout["win"], st.layout["host"]
        prev_counts = []   # (name, win off, host off) of uint32_t *Count members so far
        prev_name, prev_count = None, None   # the previous member, and the count a pointer before took
        def count_for(name):
            """the count of an array member: by name (stageCount/pStages), else when it directly
            follows its count (or a pointer that took it); otherwise a pointer to one struct"""
            key = (n, name)
            if key in COUNT_EXCEPTIONS:
                for c in prev_counts:
                    if c[0] == COUNT_EXCEPTIONS[key]: return c
            pb = name.lstrip('p').lower()
            for c in reversed(prev_counts):
                cb = c[0][:-5].lower()
                if cb and (pb.startswith(cb) or cb.startswith(pb.rstrip('s'))): return c
            if prev_counts and prev_name == prev_counts[-1][0]: return prev_counts[-1]
            return None
        for i, (base, ptr, name, dims, const, bits) in enumerate(st.members):
            wo, ho = w[2][i], h[2][i]
            if wo is None: continue
            t = resolve(base)
            took = None
            cnt = 1
            for x in dims: cnt *= x
            def entry(kind, num=4, cw=-1, ch=-1, aux=0):
                members.append(Entry(kind, wo[0], ho[0], num, cw, ch, aux, ho[1], (n, name) in OWN_ENTRY, name))
            if name == "pNext" and ptr == 1:
                entry("VK32_PNEXT")
            elif (n, name) in union_idx:
                uidx, dwo, dho = union_idx[(n, name)]
                entry("VK32_UNION", ho[1], dwo, dho, uidx)
            elif (n, name) in BY_THUNK:
                entry("VK32_THUNK")
            elif ptr == 1 and t in ok and needs[t]:
                took = count_for(name)
                cw, ch = (took[1], took[2]) if took else (-1, -1)
                entry("VK32_PTR" if const else "VK32_OUTPTR", 4, cw, ch, ok[t].sidx)
            elif ptr == 2 and t in ok and needs[t]:
                took = count_for(name)
                cw, ch = (took[1], took[2]) if took else (-1, -1)
                entry("VK32_PPTR", 4, cw, ch, ok[t].sidx)
            elif not ptr and t in ok and needs[t]:
                entry("VK32_INLINE", cnt, aux=ok[t].sidx)
            else:
                if wo[1] != ho[1]: raise RuntimeError(f"gen_vulkan32: {n}.{name} is copied but its size differs")
                entry("VK32_COPY" if ho[1] % 4 == 0 else "VK32_BYTES", ho[1])
            if not ptr and not dims and t == "uint32_t" and name.endswith("Count") and not name.startswith("max"): prev_counts.append((name, wo[0], ho[0]))   # maxFooCount is a limit
            if ptr and not took and t in ok and needs[t] and name.endswith("s") and (n, name) not in BY_THUNK: no_count.append(f"{n}.{name}")
            prev_count = took if (ptr and took) else (prev_count if ptr and prev_count and prev_name and prev_name.startswith('p') else None)
            prev_name = name
        prog = join_entries(members, h[0])
        check_entries(n, members, prog, h[0], w[0])
        if (not st.union and not differs[n] and
                any(e.kind == "VK32_PNEXT" and e.woff == 4 for e in members) and
                all(e.kind in ("VK32_COPY", "VK32_BYTES") for e in members if e.kind != "VK32_PNEXT")):
            pnext_only.add(n)
        progs[n] = (pos, len(prog))
        pos += len(prog)
        for e in prog: o.append(f"    {{ {e.kind}, {e.woff}, {e.hoff}, {e.n}, {e.cwoff}, {e.choff}, {e.aux} }},   /* {n}.{e.name} */")
    o.append("    { 0, 0, 0, 0, 0, 0, 0 }")
    o.append("};")
    o.append("static constexpr vk32_struct vk32_structs[] = {")
    for n in conv:
        st = ok[n]
        stv = stype_of(st)
        o.append(f'    {{ "{n}", {st.layout["win"][0]}, {st.layout["host"][0]}, {stv if stv else -1}, {progs[n][0]}, {progs[n][1]} }},')
    o.append("};")
    o.append(f"#define VK32_NSTRUCTS {len(conv)}")
    for n in conv: o.append(f"#define VK32_S_{n} {ok[n].sidx}")

    # commands (filter out non-command callback typedefs that lack a VKAPI_CALL prototype)
    pat = re.compile(r'typedef\s+([\w\s\*]+?)\s*\(VKAPI_PTR \*PFN_(vk\w+)\)\((.*?)\);', re.S)
    cmds = []
    core_src = strip_comments(open(core).read())
    protos = set(re.findall(r'VKAPI_CALL\s+(vk\w+)\s*\(', core_src))
    for ret, name, params in pat.findall(core_src):
        if name not in protos:
            continue
        params = " ".join(params.split())
        plist = [] if params in ("", "void") else [p.strip() for p in params.split(",")]
        args = []
        for p in plist:
            mm = re.match(r'(.*?)\b(\w+)\s*(\[\w*\])?$', p)
            tpart = mm.group(1).strip()
            base = tpart.replace("const", "").replace("*", "").strip()
            args.append((p, mm.group(2), "VkAllocationCallbacks" in p, resolve(base), tpart.count('*'), tpart.startswith("const")))
        first = plist[0].split()[0] if plist else ""
        level = 0 if name in GLOBAL else 1 if first in ("VkInstance", "VkPhysicalDevice") else 2
        cmds.append((ret.strip(), name, args, level))

    nconv = 0
    DEV_HANDLES = {"VkDevice", "VkQueue", "VkCommandBuffer", "VkExternalComputeQueueNV"}
    for idx, (ret, name, args, level) in enumerate(cmds):
        decl = ", ".join(a[0] for a in args) or "void"
        o.append(f"static PFN_{name} tt_real_{name};")
        first_type = args[0][0].split()[0] if args else ""
        is_dev = level == 2 and name not in SPECIAL and first_type in DEV_HANDLES
        target = f"__atomic_load_n(&tt_real_{name}, __ATOMIC_ACQUIRE)"
        if is_dev:
            call_raw = ", ".join(a[1] for a in args)
            rv_d = "" if ret == "void" else "return "
            o.append(f"static __attribute__((cold)) {ret} tt_vk_disp_{name}({decl}) {{ {rv_d}((PFN_{name})tt_vk_dev_dispatch((void *){args[0][1]}, {idx}))({call_raw}); }}")
        if name in SPECIAL:
            o.append(f"static VKT_WINAPI {ret} tt_vk_special_{name}({decl});")
            target = f"tt_vk_special_{name}"
        pre, post, call, counts, conv_args = [], [], [], [], []
        def count_of(k):
            """the count parameter args[k], None if it is none. A count by pointer belongs to the program, where another thread
            may write it any time: it is read once, the driver gets a copy of its own, and the program its answer."""
            p, an, alloc, t, ptr, const = args[k]
            if not re.search("Counts?$", an) or t != "uint32_t" or ptr > 1 or const: return None
            if not ptr: return an
            if an not in counts:
                counts.append(an)
                pre.append(f"    uint32_t n_{an} = vk32_read_out_u32(ar, {an});")
                call[k] = f"{an} ? &n_{an} : NULL"
            return f"n_{an}"
        for i, (p, an, alloc, t, ptr, const) in enumerate(args):
            if alloc: call.append("NULL"); continue
            if t in converting_unions:
                raise RuntimeError(f"gen_vulkan32: converting union {t} passed directly to command {name}")
            if ptr == 1 and t in ok and needs[t] and name != "vkSetHdrMetadataEXT":
                cnt = count_of(i - 1) if i > 0 else None
                if not cnt and i > 1 and args[i - 1][4] == 1 and (args[i - 1][3] in ok or args[i - 1][3].startswith("Vk")):
                    cnt = count_of(i - 2)   # two arrays sharing one count
                if not cnt and any("Count" in a[1] or a[3] == "uint32_t" and a[4] and not a[5] for a in args[:i]) and (name, an) not in ONE: no_count.append(f"{name}.{an}")
                cnt = cnt or "1"
                conv_args.append((i, an, t, cnt, const))
                fn_in = "vk32_in" if const else "vk32_in_out"
                pre.append(f"    void *h{i} = {fn_in}(ar, {ok[t].sidx}, {an}, {cnt});")
                call.append(f"({p.rsplit(an, 1)[0].strip()})h{i}")
                if not const:
                    post.append(f"    vk32_out({ok[t].sidx}, {an}, h{i}, {cnt});")
            else:
                call.append(an)
        if name == "vkGetDeviceFaultInfoEXT":
            aidx, infos = ok[resolve("VkDeviceFaultAddressInfoEXT")].sidx, "((VkDeviceFaultInfoEXT *)h2)->pAddressInfos"
            n = "((VkDeviceFaultCountsEXT *)h1)->addressInfoCount"
            pre.append("    void *_w_fault_infos = NULL; uint32_t _w_fault_cap = 0;")
            pre.append(f"    if (h1 && h2) {{ _w_fault_infos = {infos}; _w_fault_cap = {n}; {infos} = (VkDeviceFaultAddressInfoEXT *)vk32_in_out(ar, {aidx}, _w_fault_infos, _w_fault_cap); }}")
            post.append(f"    if (h1 && h2 && _w_fault_infos) {{ uint32_t _n_out = {n}; if (_n_out > _w_fault_cap) _n_out = _w_fault_cap; vk32_out({aidx}, _w_fault_infos, {infos}, _n_out); }}")
        elif name == "vkBeginCommandBuffer":
            aidx = ok[resolve("VkCommandBufferInheritanceInfo")].sidx
            pre.append(f"    if (h1 && !ar->oom) {{ VkCommandBufferBeginInfo *_bi = (VkCommandBufferBeginInfo *)h1; _bi->pInheritanceInfo = (_bi->pInheritanceInfo && vk32_cb_is_secondary(commandBuffer)) ? (const VkCommandBufferInheritanceInfo *)vk32_in(ar, {aidx}, _bi->pInheritanceInfo, 1) : NULL; }}")
        guard = name not in BLOCKING and name not in SPECIAL_SELF_NS
        if not pre:
            rv = "" if ret == "void" else "return "
            # forget before the host destroy: once it returns the handle value may be reused by another thread
            hook = (" vk32_gpl_forget(device, pipeline);" if name == "vkDestroyPipeline" else
                    " vk32_deferred_forget(device, operation);" if name == "vkDestroyDeferredOperationKHR" else
                    " vk32_cb_forget(commandBufferCount, pCommandBuffers);" if name == "vkFreeCommandBuffers" else
                    " vk32_cb_forget_pool(device, commandPool);" if name == "vkDestroyCommandPool" else "")
            if guard:
                if ret == "void":
                    o.append(f"static VKT_WINAPI void tt_vk_{name}({decl}) {{{hook} tt_nosuspend_enter(); {target}({', '.join(call)}); tt_nosuspend_leave(); }}")
                else:
                    o.append(f"static VKT_WINAPI {ret} tt_vk_{name}({decl}) {{{hook} tt_nosuspend_enter(); {ret} _r = {target}({', '.join(call)}); tt_nosuspend_leave(); return _r; }}")
            else:
                o.append(f"static VKT_WINAPI {ret} tt_vk_{name}({decl}) {{{hook} {rv}{target}({', '.join(call)}); }}")
            continue
        deferred = next((a[1] for a in args if a[3] == "VkDeferredOperationKHR" and a[4] == 0), None)
        fast_pnext = (not deferred and not post and not counts and
                      name not in ("vkCreateGraphicsPipelines", "vkGetDeviceFaultInfoEXT", "vkBeginCommandBuffer", "vkAllocateCommandBuffers") and
                      len(conv_args) == 1 and conv_args[0][3] == "1" and conv_args[0][4] and
                      conv_args[0][2] in pnext_only and ok[conv_args[0][2]].layout["win"][0] <= 4096)
        nconv += 1
        if fast_pnext:
            o.append(f"static __attribute__((noinline, cold)) {ret} tt_vk_slow_{name}({decl})")
        else:
            o.append(f"static VKT_WINAPI {ret} tt_vk_{name}({decl})")
        o.append("{")
        # a deferred host operation may read the converted parameters after the call returns
        if deferred:
            if ret != "VkResult":
                raise RuntimeError(f"gen_vulkan32: deferrable command {name} does not return VkResult")
            if args[0][3] != "VkDevice":
                raise RuntimeError(f"gen_vulkan32: deferrable command {name} does not take a VkDevice first")
            key = f"{args[0][1]}, {deferred}"   # non-dispatchable handles are only unique per device
            o.append(f"    vk32_arena ar_s, *ar = vk32_deferred_begin({key}, &ar_s);")
            o.append("    if (!ar) return VK_ERROR_OUT_OF_HOST_MEMORY;")
            free_ar = f"vk32_deferred_end({key}, ar, &ar_s, {{r}});"
        else:
            o.append("    vk32_arena ar_s, *ar = &ar_s; vk32_arena_init(ar);")
            free_ar = "vk32_arena_free(ar);"
        if name == "vkCreateGraphicsPipelines":
            o.append("    VkDevice _prev_dev = vk32_cur_dev; vk32_cur_dev = device;")
        o.extend(pre)
        if name == "vkCreateGraphicsPipelines":
            o.append("    vk32_cur_dev = _prev_dev;")
        if pre:   # a conversion out of memory: fail like the host would rather than pass it a NULL
            fail = "VK_ERROR_OUT_OF_HOST_MEMORY" if ret == "VkResult" else "" if ret == "void" else f"({ret})0"
            o.append(f"    if (ar->oom) {{ {free_ar.format(r='VK_ERROR_OUT_OF_HOST_MEMORY')} return{' ' + fail if fail else ''}; }}")
        if guard: o.append("    tt_nosuspend_enter();")
        if ret == "void": o.append(f"    {target}({', '.join(call)});")
        else: o.append(f"    {ret} r = {target}({', '.join(call)});")
        if guard: o.append("    tt_nosuspend_leave();")
        for an in counts: o.append(f"    if ({an}) tt_poke_copy({an}, &n_{an}, sizeof n_{an});")
        if name == "vkCreateGraphicsPipelines":
            o.append("    if ((r == VK_SUCCESS || r == VK_PIPELINE_COMPILE_REQUIRED) && pPipelines) vk32_gpl_record(device, (const VkGraphicsPipelineCreateInfo *)h3, createInfoCount, pPipelines);")
        elif name == "vkAllocateCommandBuffers":
            o.append("    if (r == VK_SUCCESS && h1 && pCommandBuffers) vk32_cb_record(device, (const VkCommandBufferAllocateInfo *)h1, pCommandBuffers);")
        if post:
            if ret == "VkResult":
                o.append("    if (r == VK_SUCCESS || r == VK_INCOMPLETE) {")
                for line in post: o.append("    " + line)
                o.append("    }")
            else:
                o.extend(post)
        o.append("    " + free_ar.format(r="r"))
        if ret != "void": o.append("    return r;")
        o.append("}")
        if fast_pnext:
            fi, fan, ft = conv_args[0][0], conv_args[0][1], conv_args[0][2]
            wsize = ok[ft].layout["win"][0]
            fast_call = [fan if i == fi else c for i, c in enumerate(call)]
            raw_args = ", ".join(a[1] for a in args)
            rv = "" if ret == "void" else "return "
            o.append(f"static VKT_WINAPI {ret} tt_vk_{name}({decl})")
            o.append("{")
            o.append("    void *_pn = NULL;")
            o.append(f"    if (__builtin_expect(!{fan} || ((((uintptr_t){fan} & 4095u) <= {4096 - wsize}u) && tt_peek_ptr((const char *){fan} + 4, &_pn) && !_pn), 1)) {{")
            if guard:
                if ret == "void":
                    o.append(f"        tt_nosuspend_enter(); {target}({', '.join(fast_call)}); tt_nosuspend_leave(); return;")
                else:
                    o.append(f"        tt_nosuspend_enter(); {ret} _r = {target}({', '.join(fast_call)}); tt_nosuspend_leave(); return _r;")
            else:
                if ret == "void":
                    o.append(f"        {target}({', '.join(fast_call)}); return;")
                else:
                    o.append(f"        return {target}({', '.join(fast_call)});")
            o.append("    }")
            o.append(f"    {rv}tt_vk_slow_{name}({raw_args});")
            o.append("}")
    if no_count: raise RuntimeError(f"gen_vulkan32: no count found for {', '.join(no_count)}: see COUNT_EXCEPTIONS, ONE and BY_THUNK")
    o.append("")
    o.append("typedef struct { const char *name; void *thunk; void **real; void *disp; int level; uint8_t has_dev_dispatch; } tt_vk_func;")
    o.append("static const tt_vk_func tt_vk_funcs[] = {")
    for ret, name, args, level in cmds:
        first_type = args[0][0].split()[0] if args else ""
        has_dd = 1 if (level == 2 and name not in SPECIAL and first_type in DEV_HANDLES) else 0
        disp = f"(void *)tt_vk_disp_{name}" if has_dd else "NULL"
        o.append(f'    {{ "{name}", (void *)tt_vk_{name}, (void **)&tt_real_{name}, {disp}, {level}, {has_dd} }},')
    o.append("};")
    o.append(f"#define TT_VK_NFUNCS {len(cmds)}")
    o.append("#endif")
    open(sys.argv[2], "w").write("\n".join(o) + "\n")
    print(f"gen_vulkan32: {len(cmds)} commands ({nconv} converting), {len(conv)} converted structs "
          f"({sum(1 for n in conv if differs[n])} with different layouts), {len(unions_code)} tagged unions ({arm_pos} arms), "
          f"{len(structs) - len(ok)} structs not laid out")

if __name__ == "__main__":
    main()

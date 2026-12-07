#!/usr/bin/env python3
"""
Generate the 32-bit Vulkan bridge: stdcall thunks plus layout tables for struct conversion.

On i386, MSVC aligns 64-bit members (uint64_t, VkDeviceSize, VkDeviceAddress, VkFlags64,
non-dispatchable handles, double) to 8 bytes; the Linux i386 ABI aligns them to 4. Every struct
containing one (directly or nested) has a different layout on the two sides. This script computes
both layouts from the vendored headers and emits:

  - vk32_structs[]: per struct its Windows/host sizes, sType and a member program
    (COPY n bytes, INLINE struct x count, PTR to struct array with a count member, PPTR to an array
    of struct pointers, PNEXT chain), interpreted by src/vulkan32.h at run time;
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

SPECIAL = {
    "vkGetInstanceProcAddr", "vkGetDeviceProcAddr", "vkCreateInstance", "vkDestroyInstance",
    "vkEnumerateInstanceExtensionProperties", "vkEnumerateDeviceExtensionProperties",
    "vkGetPhysicalDeviceSurfaceCapabilitiesKHR", "vkGetPhysicalDeviceSurfaceCapabilities2KHR",
    "vkGetPhysicalDeviceSurfaceFormatsKHR", "vkGetPhysicalDeviceSurfaceFormats2KHR",
    "vkGetPhysicalDeviceProperties2", "vkGetPhysicalDeviceProperties2KHR",
    "vkDestroySurfaceKHR", "vkGetPhysicalDeviceSurfaceSupportKHR", "vkCreateDebugUtilsMessengerEXT", "vkDestroyDebugUtilsMessengerEXT",
    # swapchains on this process's windows (vulkan.cpp, bugs 266, 282) and WSI diagnostics
    "vkCreateSwapchainKHR", "vkDestroySwapchainKHR", "vkGetSwapchainImagesKHR", "vkAcquireNextImageKHR", "vkAcquireNextImage2KHR",
    "vkQueuePresentKHR", "vkWaitForPresentKHR", "vkWaitForPresent2KHR", "vkGetSwapchainStatusKHR",
    "vkReleaseSwapchainImagesKHR", "vkReleaseSwapchainImagesEXT",
    "vkSetSwapchainPresentTimingQueueSizeEXT", "vkGetSwapchainTimingPropertiesEXT",
    "vkGetSwapchainTimeDomainPropertiesEXT", "vkGetPastPresentationTimingEXT",
    "vkCreateDebugReportCallbackEXT", "vkDestroyDebugReportCallbackEXT", "vkCreateDevice", "vkDestroyDevice",
    "vkEnumerateInstanceLayerProperties", "vkEnumerateDeviceLayerProperties", "vkEnumerateInstanceVersion", "vkWaitSemaphores",
    # the QPC time domain (vulkan.cpp)
    "vkGetPhysicalDeviceCalibrateableTimeDomainsKHR", "vkGetPhysicalDeviceCalibrateableTimeDomainsEXT",
    "vkGetCalibratedTimestampsKHR", "vkGetCalibratedTimestampsEXT",
    # VK_KHR_external_{memory,semaphore,fence}_win32 handle-type and pNext translation
    "vkGetPhysicalDeviceImageFormatProperties2", "vkGetPhysicalDeviceImageFormatProperties2KHR",
    "vkGetPhysicalDeviceExternalBufferProperties", "vkGetPhysicalDeviceExternalBufferPropertiesKHR",
    "vkGetPhysicalDeviceExternalSemaphoreProperties", "vkGetPhysicalDeviceExternalSemaphorePropertiesKHR",
    "vkGetPhysicalDeviceExternalFenceProperties", "vkGetPhysicalDeviceExternalFencePropertiesKHR",
    "vkCreateImage", "vkCreateBuffer", "vkAllocateMemory", "vkFreeMemory",
    "vkCreateSemaphore", "vkDestroySemaphore", "vkCreateFence", "vkDestroyFence",
}
# array members whose count does not follow the naming convention
COUNT_EXCEPTIONS = {
    ("VkWriteDescriptorSet", "pImageInfo"): "descriptorCount",
    ("VkWriteDescriptorSet", "pBufferInfo"): "descriptorCount",
    ("VkWriteDescriptorSet", "pTexelBufferView"): "descriptorCount",
}
GLOBAL = {"vkCreateInstance", "vkEnumerateInstanceExtensionProperties",
          "vkEnumerateInstanceLayerProperties", "vkEnumerateInstanceVersion", "vkGetInstanceProcAddr"}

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
    enums = set(m.group(1) for m in re.finditer(r'typedef\s+enum\s+(\w+)\s*\{', src))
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
        if st.union:   # the active member is unknown: unions are copied verbatim
            needs[n] = False
            return False
        r = diff(n) or any(mm[2] == "pNext" for mm in st.members)
        for (base, ptr, name, dims, const, bits) in st.members:
            t = resolve(base)
            if t in ok and t != n and (ptr or True) and need(t, stack + (n,)): r = True
        needs[n] = r
        return r
    for n in ok: need(n)

    conv = [n for n in ok if needs[n]]
    for i, n in enumerate(conv): ok[n].sidx = i
    o = ["/* generated by gen/gen_vulkan32.py - do not edit */"]
    o.append("#define VKT_WINAPI __attribute__((stdcall))")
    o.append("static void *tt_vk_dev_dispatch(void *handle, int idx);")
    # member programs
    o.append("static const vk32_member vk32_members[] = {")
    starts, pos = {}, 0
    for n in conv:
        st = ok[n]
        starts[n] = pos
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
            if name == "pNext" and ptr == 1:
                o.append(f"    {{ VK32_PNEXT, {wo[0]}, {ho[0]}, 4, -1, -1, 0 }},   /* {n}.{name} */"); pos += 1
            elif ptr == 1 and t in ok and needs[t]:
                took = count_for(name)
                cw, ch = (took[1], took[2]) if took else (-1, -1)
                kind = "VK32_PTR" if const else "VK32_OUTPTR"
                o.append(f"    {{ {kind}, {wo[0]}, {ho[0]}, 4, {cw}, {ch}, {ok[t].sidx} }},   /* {n}.{name} */"); pos += 1
            elif ptr == 2 and t in ok and needs[t]:
                took = count_for(name)
                cw, ch = (took[1], took[2]) if took else (-1, -1)
                o.append(f"    {{ VK32_PPTR, {wo[0]}, {ho[0]}, 4, {cw}, {ch}, {ok[t].sidx} }},   /* {n}.{name} */"); pos += 1
            elif not ptr and t in ok and needs[t]:
                o.append(f"    {{ VK32_INLINE, {wo[0]}, {ho[0]}, {cnt}, -1, -1, {ok[t].sidx} }},   /* {n}.{name} */"); pos += 1
            else:
                o.append(f"    {{ VK32_COPY, {wo[0]}, {ho[0]}, {min(wo[1], ho[1])}, -1, -1, 0 }},   /* {n}.{name} */"); pos += 1
            if not ptr and not dims and t == "uint32_t" and name.endswith("Count") and not name.startswith("max"): prev_counts.append((name, wo[0], ho[0]))   # maxFooCount is a limit
            prev_count = took if (ptr and took) else (prev_count if ptr and prev_count and prev_name and prev_name.startswith('p') else None)
            prev_name = name
    o.append("    { 0, 0, 0, 0, 0, 0, 0 }")
    o.append("};")
    o.append("static const vk32_struct vk32_structs[] = {")
    for n in conv:
        st = ok[n]
        nm = sum(1 for i in range(len(st.members)) if st.layout["win"][2][i] is not None)
        stv = stype_of(st)
        o.append(f'    {{ "{n}", {st.layout["win"][0]}, {st.layout["host"][0]}, {stv if stv else "(VkStructureType)-1"}, {starts[n]}, {nm} }},')
    o.append("};")
    o.append(f"#define VK32_NSTRUCTS {len(conv)}")
    for n in conv: o.append(f"#define VK32_S_{n} {ok[n].sidx}")

    # commands
    pat = re.compile(r'typedef\s+([\w\s\*]+?)\s*\(VKAPI_PTR \*PFN_(vk\w+)\)\((.*?)\);', re.S)
    cmds = []
    core_src = strip_comments(open(core).read())
    for ret, name, params in pat.findall(core_src):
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
        pre, post, call = [], [], []
        for i, (p, an, alloc, t, ptr, const) in enumerate(args):
            if alloc: call.append("NULL"); continue
            if ptr == 1 and t in ok and needs[t]:
                cnt = "1"
                if i > 0:
                    pp = args[i - 1]
                    if pp[1].endswith("Count") and pp[3] == "uint32_t" and pp[4] == 0: cnt = pp[1]
                    elif pp[1].endswith("Count") and pp[3] == "uint32_t" and pp[4] == 1: cnt = f"({pp[1]} ? *{pp[1]} : 0)"
                    elif i > 1 and args[i - 2][1].endswith("Count") and args[i - 2][3] == "uint32_t" and args[i - 2][4] == 0 and pp[4] == 1 and pp[3] in ok and needs[pp[3]]:
                        cnt = args[i - 2][1]   # two arrays sharing one count
                pre.append(f"    void *h{i} = vk32_in(&ar, {ok[t].sidx}, {an}, {cnt});")
                call.append(f"({p.rsplit(an, 1)[0].strip()})h{i}")
                if not const:
                    post.append(f"    vk32_out({ok[t].sidx}, {an}, h{i}, {cnt});")
            else:
                call.append(an)
        if not pre and name not in SPECIAL:
            rv = "" if ret == "void" else "return "
            hook = " vk32_gpl_forget(pipeline);" if name == "vkDestroyPipeline" else ""
            o.append(f"static VKT_WINAPI {ret} tt_vk_{name}({decl}) {{{hook} {rv}{target}({', '.join(call)}); }}")
            continue
        nconv += 1
        o.append(f"static VKT_WINAPI {ret} tt_vk_{name}({decl})")
        o.append("{")
        o.append("    vk32_arena ar; vk32_arena_init(&ar);")
        o.extend(pre)
        if ret == "void": o.append(f"    {target}({', '.join(call)});")
        else: o.append(f"    {ret} r = {target}({', '.join(call)});")
        if name == "vkCreateGraphicsPipelines":
            o.append("    if ((r == VK_SUCCESS || r == VK_PIPELINE_COMPILE_REQUIRED) && pPipelines) vk32_gpl_record((const char *)pCreateInfos, createInfoCount, pPipelines);")
        if post:
            if ret == "VkResult":
                o.append("    if (r == VK_SUCCESS || r == VK_INCOMPLETE) {")
                for line in post: o.append("    " + line)
                o.append("    }")
            else:
                o.extend(post)
        o.append("    vk32_arena_free(&ar);")
        if ret != "void": o.append("    return r;")
        o.append("}")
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
    open(sys.argv[2], "w").write("\n".join(o) + "\n")
    bad_unions = [n for n, st in ok.items() if st.union and st.layout["win"][0] != st.layout["host"][0]]
    if bad_unions: print("gen_vulkan32: unions with different sizes (copied best effort): " + ", ".join(bad_unions))
    print(f"gen_vulkan32: {len(cmds)} commands ({nconv} converting), {len(conv)} converted structs "
          f"({sum(1 for n in conv if differs[n])} with different layouts), {len(structs) - len(ok)} structs not laid out")

if __name__ == "__main__":
    main()

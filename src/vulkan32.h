/*
 * 32-bit Vulkan structure conversion (Windows i386 layout <-> Linux i386 layout), driven by the
 * tables gen/gen_vulkan32.py writes into vk_thunks.inc. Declarations come first (the generated
 * thunks use them); VK32_IMPLEMENTATION, defined after the include, provides the interpreter.
 *
 *   vk32_in       Windows -> host, deep: nested structs, arrays of structs, arrays of struct
 *                 pointers, pNext chains (known sTypes are converted, unknown ones dropped)
 *   vk32_out      host -> Windows into the caller's memory after a call: inline data and the
 *                 pNext chain (matched by sType); pointers the caller passed stay as they were
 *   vk32_to_win   host -> Windows into new memory (data handed to application callbacks)
 * Temporary memory comes from a per-call arena (a small inline buffer, then heap chunks).
 */
#if !defined(VK32_DECLARED) && !defined(__x86_64__)
#define VK32_DECLARED
enum { VK32_COPY = 1, VK32_INLINE, VK32_PTR, VK32_OUTPTR, VK32_PPTR, VK32_PNEXT, VK32_UNION, VK32_BYTES, VK32_ZERO, VK32_THUNK };
typedef struct { int kind, woff, hoff, n, count_woff, count_hoff, aux; } vk32_member;
typedef struct { int32_t disc; int kind, n, aux; } vk32_union_arm;
typedef struct { int first, n; } vk32_union;
typedef struct { const char *name; unsigned wsize, hsize; int stype, first, nm; } vk32_struct;
typedef struct vk32_chunk { struct vk32_chunk *next; } vk32_chunk;
/* oom: a conversion ran out of memory; the thunk fails the call instead of handing the host a NULL it never passed */
typedef struct { char *cur, *end; vk32_chunk *chunks; bool oom; char buf[1024] __attribute__((aligned(16))); } vk32_arena;
static inline void vk32_arena_init(vk32_arena *a) { a->cur = a->buf; a->end = a->buf + sizeof a->buf; a->chunks = NULL; a->oom = false; }
static void vk32_arena_free(vk32_arena *a);
static vk32_arena *vk32_deferred_begin(VkDevice dev, VkDeferredOperationKHR op, vk32_arena *stack);
static void vk32_deferred_end(VkDevice dev, VkDeferredOperationKHR op, vk32_arena *a, vk32_arena *stack, VkResult r);
static void vk32_deferred_forget(VkDevice dev, VkDeferredOperationKHR op);
static void vk32_deferred_forget_device(VkDevice dev);
static void *vk32_in(vk32_arena *a, int s, const void *win, uint32_t count);
static void vk32_out(int s, void *win, const void *host, uint32_t count);
static void *vk32_to_win(vk32_arena *a, int s, const void *host, uint32_t count);
static __thread VkDevice vk32_cur_dev;
static void vk32_gpl_record(VkDevice dev, const char *w_infos, uint32_t count, const VkPipeline *pipes);
static void vk32_gpl_forget(VkDevice dev, VkPipeline p);
static void vk32_gpl_forget_device(VkDevice dev);
#endif

#if defined(VK32_IMPLEMENTATION) && !defined(__x86_64__)
static void *vk32_alloc(vk32_arena *a, size_t n)
{
    if (n > SIZE_MAX - sizeof(vk32_chunk) - 31) { a->oom = true; return NULL; }
    n = (n + 15) & ~(size_t)15;
    if ((size_t)(a->end - a->cur) < n) {
        size_t sz = n > 16384 ? n : 16384;
        vk32_chunk *c = (vk32_chunk *)malloc(sizeof(vk32_chunk) + 16 + sz);
        if (!c) { a->oom = true; return NULL; }
        c->next = a->chunks; a->chunks = c;
        a->cur = (char *)(((uintptr_t)(c + 1) + 15) & ~(uintptr_t)15);
        a->end = a->cur + sz;
    }
    void *p = a->cur;
    a->cur += n;
    return p;
}
static void vk32_arena_free(vk32_arena *a)
{
    while (a->chunks) { vk32_chunk *c = a->chunks; a->chunks = c->next; free(c); }
}
/* VK_KHR_deferred_host_operations: the implementation may read a deferred command's parameters until the
 * operation completes, so their converted copies live in a heap arena the operation owns. It is replaced when
 * the next command is deferred on the operation and freed by vkDestroyDeferredOperationKHR (both only valid
 * once the previous command completed). */
typedef struct vk32_deferred { struct vk32_deferred *next; VkDevice dev; VkDeferredOperationKHR op; vk32_arena ar; } vk32_deferred;
static pthread_mutex_t vk32_deferred_lock = PTHREAD_MUTEX_INITIALIZER;
static vk32_deferred *vk32_deferred_list;
static vk32_deferred *vk32_deferred_unlink(VkDevice dev, VkDeferredOperationKHR op)   /* under vk32_deferred_lock */
{
    for (vk32_deferred **p = &vk32_deferred_list; *p; p = &(*p)->next)
        if ((*p)->dev == dev && (*p)->op == op) { vk32_deferred *d = *p; *p = d->next; return d; }
    return NULL;
}
static void vk32_deferred_free(vk32_deferred *d) { if (d) { vk32_arena_free(&d->ar); free(d); } }
static vk32_arena *vk32_deferred_begin(VkDevice dev, VkDeferredOperationKHR op, vk32_arena *stack)
{
    if (op == VK_NULL_HANDLE) { vk32_arena_init(stack); return stack; }
    vk32_deferred *d = (vk32_deferred *)malloc(sizeof *d);
    if (!d) return NULL;
    d->next = NULL;
    d->dev = dev;
    d->op = op;
    vk32_arena_init(&d->ar);
    return &d->ar;
}
static void vk32_deferred_end(VkDevice dev, VkDeferredOperationKHR op, vk32_arena *a, vk32_arena *stack, VkResult r)
{
    if (a == stack) { vk32_arena_free(a); return; }
    vk32_deferred *d = (vk32_deferred *)((char *)a - offsetof(vk32_deferred, ar));
    if (r != VK_OPERATION_DEFERRED_KHR) { vk32_deferred_free(d); return; }   /* finished (or failed) in the call */
    pthread_mutex_lock(&vk32_deferred_lock);
    vk32_deferred *old = vk32_deferred_unlink(dev, op);
    d->next = vk32_deferred_list;
    vk32_deferred_list = d;
    pthread_mutex_unlock(&vk32_deferred_lock);
    vk32_deferred_free(old);
}
static void vk32_deferred_forget(VkDevice dev, VkDeferredOperationKHR op)
{
    if (op == VK_NULL_HANDLE) return;
    pthread_mutex_lock(&vk32_deferred_lock);
    vk32_deferred *d = vk32_deferred_unlink(dev, op);
    pthread_mutex_unlock(&vk32_deferred_lock);
    vk32_deferred_free(d);
}
static void vk32_deferred_forget_device(VkDevice dev)
{
    if (!dev) return;
    vk32_deferred *gone = NULL;
    pthread_mutex_lock(&vk32_deferred_lock);
    for (vk32_deferred **p = &vk32_deferred_list; *p; ) {
        if ((*p)->dev == dev) {
            vk32_deferred *d = *p;
            *p = d->next;
            d->next = gone;
            gone = d;
        } else {
            p = &(*p)->next;
        }
    }
    pthread_mutex_unlock(&vk32_deferred_lock);
    while (gone) { vk32_deferred *n = gone->next; vk32_deferred_free(gone); gone = n; }
}
/* sType -> struct index: sorted on first use */
typedef struct { int stype, s; } vk32_stype_ent;
static vk32_stype_ent *vk32_stypes;
static int vk32_nstypes;
static int vk32_cmp(const void *x, const void *y) { int a = ((const vk32_stype_ent *)x)->stype, b = ((const vk32_stype_ent *)y)->stype; return a < b ? -1 : a > b; }
static int vk32_lookup(VkStructureType t, vk32_arena *a)   /* a: optional, flagged on out of memory */
{
    vk32_stype_ent *tab = __atomic_load_n(&vk32_stypes, __ATOMIC_ACQUIRE);
    if (!tab) {
        vk32_stype_ent *nt = (vk32_stype_ent *)malloc(sizeof *nt * VK32_NSTRUCTS);
        if (!nt) { if (a) a->oom = true; return -1; }
        int n = 0;
        for (int i = 0; i < VK32_NSTRUCTS; i++) if (vk32_structs[i].stype != -1) nt[n++] = { vk32_structs[i].stype, i };
        qsort(nt, (size_t)n, sizeof *nt, vk32_cmp);
        vk32_nstypes = n;
        vk32_stype_ent *expected = NULL;
        if (!__atomic_compare_exchange_n(&vk32_stypes, &expected, nt, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) free(nt);
        tab = __atomic_load_n(&vk32_stypes, __ATOMIC_ACQUIRE);
    }
    int lo = 0, hi = vk32_nstypes - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (tab[mid].stype == (int)t) return tab[mid].s;
        if (tab[mid].stype < (int)t) lo = mid + 1; else hi = mid - 1;
    }
    return -1;
}
typedef struct { VkStructureType sType; void *pNext; } vk32_base;   /* identical on both sides */

/* In 4-byte steps, n a multiple of 4 (the generator checks it): memcpy and memset of an unknown length are rep movsb and
 * rep stosl on i386, 30 cycles for 4 bytes, and wider loads would wait for the narrower stores the program just made.
 * The asm keeps the compiler from turning the loops back into those; tools/audit_guardrails.py looks for them in the object. */
static inline __attribute__((always_inline)) void vk32_copy4(char *to, const char *from)
{
    uint32_t v;
    memcpy(&v, from, sizeof v);
    __asm__("" : "+r"(v));
    memcpy(to, &v, sizeof v);
}
static inline __attribute__((always_inline)) void vk32_copy(char *to, const char *from, int n)
{
    if (__builtin_constant_p(n)) {
#pragma GCC unroll 32
        for (int i = 0; i < n; i += 4) vk32_copy4(to + i, from + i);
        return;
    }
    for (int i = 0; i < n; i += 4) vk32_copy4(to + i, from + i);
}
static inline __attribute__((always_inline)) void vk32_clear(char *to, int n)
{
    static const uint32_t zero = 0;
    for (int i = 0; i < n; i += 4) vk32_copy4(to + i, (const char *)&zero);
}
static inline __attribute__((always_inline)) void vk32_copy_bytes(char *to, const char *from, int n)   /* no from: zeroes */
{
    for (int i = 0; i < n; i++) {
        int v = from ? from[i] : 0;
        __asm__("" : "+q"(v));
        to[i] = (char)v;
    }
}
static void vk32_conv_in(vk32_arena *a, int s, const char *w, char *h, int depth = 0, bool walk_pnext = true);
static void *vk32_in_d(vk32_arena *a, int s, const void *win, uint32_t count, int depth);
static void *vk32_chain_in(vk32_arena *a, const void *w, int depth = 0)
{
    if (depth >= 64) return NULL;
    void *head = NULL;
    void **tail = &head;
    int steps = 0;
    NTSTATUS pst = 0;
    for (const vk32_base *n = (const vk32_base *)w; n && steps < 1024; steps++) {
        vk32_base hdr;
        if (!tt_probe_read_val(n, &hdr, &pst)) { a->oom = true; return head; }
        size_t win32_sz = 0;
        if (hdr.sType == VK_STRUCTURE_TYPE_IMPORT_MEMORY_WIN32_HANDLE_INFO_KHR ||
            hdr.sType == VK_STRUCTURE_TYPE_EXPORT_MEMORY_WIN32_HANDLE_INFO_KHR ||
            hdr.sType == VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_WIN32_HANDLE_INFO_KHR ||
            hdr.sType == VK_STRUCTURE_TYPE_EXPORT_FENCE_WIN32_HANDLE_INFO_KHR)
            win32_sz = 20;
        else if (hdr.sType == VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR ||
                 hdr.sType == VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_NV)
            win32_sz = 36;
        else if (hdr.sType == VK_STRUCTURE_TYPE_D3D12_FENCE_SUBMIT_INFO_KHR)
            win32_sz = 24;
        else if (hdr.sType == VK_STRUCTURE_TYPE_IMPORT_MEMORY_WIN32_HANDLE_INFO_NV ||
                 hdr.sType == VK_STRUCTURE_TYPE_EXPORT_MEMORY_WIN32_HANDLE_INFO_NV)
            win32_sz = 16;
        char *h = NULL;
        if (win32_sz) {
            /* All Win32-only pNext structs above contain only 32-bit fields (sType, pointers,
             * uint32_t) with identical layout on Windows i386 and Linux i386; preserve them
             * for tt_vk_special_*. */
            if (!tt_probe_read_range(n, win32_sz, &pst)) { a->oom = true; return head; }
            h = (char *)vk32_alloc(a, win32_sz);
            if (!h) return head;
            memcpy(h, n, win32_sz);
            *(void **)(h + 4) = NULL;
        } else {
            int s = vk32_lookup(hdr.sType, a);
            if (s < 0) { n = (const vk32_base *)hdr.pNext; continue; }   /* newer than our headers: the host could not use it either */
            if (!tt_probe_read_range(n, vk32_structs[s].wsize, &pst)) { a->oom = true; return head; }
            h = (char *)vk32_alloc(a, vk32_structs[s].hsize);
            if (!h) return head;
            vk32_conv_in(a, s, (const char *)n, h, depth + 1, false);
            *(void **)(h + 4) = NULL;
        }
        *tail = h;
        tail = (void **)(h + 4);
        n = (const vk32_base *)hdr.pNext;
    }
    return head;
}
/* Spec-ignored pointer guards for structs whose pointers are only valid under specific enum/stage/state discriminants
 * (calling code is allowed by the Vulkan spec to leave inactive pointers uninitialized). */
static inline bool vk32_write_desc_ptr_active(const char *w, int woff)
{
    static_assert(offsetof(VkWriteDescriptorSet, descriptorType) == 28, "VkWriteDescriptorSet.descriptorType offset");
    static_assert(offsetof(VkWriteDescriptorSet, pImageInfo) == 32, "VkWriteDescriptorSet.pImageInfo offset");
    static_assert(offsetof(VkWriteDescriptorSet, pBufferInfo) == 36, "VkWriteDescriptorSet.pBufferInfo offset");
    static_assert(offsetof(VkWriteDescriptorSet, pTexelBufferView) == 40, "VkWriteDescriptorSet.pTexelBufferView offset");
    VkDescriptorType dt;
    memcpy(&dt, w + 28, sizeof dt);
    if (woff == 32) {
        switch (dt) {
        case VK_DESCRIPTOR_TYPE_SAMPLER:
        case VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER:
        case VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE:
        case VK_DESCRIPTOR_TYPE_STORAGE_IMAGE:
        case VK_DESCRIPTOR_TYPE_INPUT_ATTACHMENT:
        case VK_DESCRIPTOR_TYPE_SAMPLE_WEIGHT_IMAGE_QCOM:
        case VK_DESCRIPTOR_TYPE_BLOCK_MATCH_IMAGE_QCOM:
            return true;
        default:
            return false;
        }
    }
    if (woff == 36) {
        switch (dt) {
        case VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER:
        case VK_DESCRIPTOR_TYPE_STORAGE_BUFFER:
        case VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER_DYNAMIC:
        case VK_DESCRIPTOR_TYPE_STORAGE_BUFFER_DYNAMIC:
            return true;
        default:
            return false;
        }
    }
    if (woff == 40)
        return dt == VK_DESCRIPTOR_TYPE_UNIFORM_TEXEL_BUFFER || dt == VK_DESCRIPTOR_TYPE_STORAGE_TEXEL_BUFFER;
    return true;
}

static pthread_mutex_t vk32_gpl_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t vk32_gpl_count;
struct vk32_gpl_key {
    VkDevice dev;
    uint64_t pipe;
    bool operator==(const vk32_gpl_key &o) const { return dev == o.dev && pipe == o.pipe; }
};
struct vk32_gpl_key_hash {
    size_t operator()(const vk32_gpl_key &k) const
    {
        uint64_t h = k.pipe ^ ((uint64_t)(uintptr_t)k.dev * 0x9E3779B97F4A7C15ull);
        h ^= h >> 33; h *= 0xff51afd7ed558ccdull; h ^= h >> 33;
        return (size_t)h;
    }
};
static std::unordered_map<vk32_gpl_key, VkGraphicsPipelineLibraryFlagsEXT, vk32_gpl_key_hash> *vk32_gpl_map(void)
{
    static auto *m = new std::unordered_map<vk32_gpl_key, VkGraphicsPipelineLibraryFlagsEXT, vk32_gpl_key_hash>();
    return m;
}
static VkGraphicsPipelineLibraryFlagsEXT vk32_gpl_linked_flags(VkDevice dev, const VkPipeline *libs, uint32_t n, vk32_arena *a)
{
    if (!libs || !n) return 0;
    if (n > 4096u) { if (a) a->oom = true; return 0; }
    NTSTATUS pst = 0;
    size_t bytes = (size_t)n * sizeof(VkPipeline);
    if (!tt_probe_read_range(libs, bytes, &pst)) { if (a) a->oom = true; return 0; }
    if (!__atomic_load_n(&vk32_gpl_count, __ATOMIC_ACQUIRE)) return 0;
    VkPipeline stack_libs[32];
    VkPipeline *tmp = n <= 32u ? stack_libs : (VkPipeline *)malloc(bytes);
    if (!tmp) { if (a) a->oom = true; return 0; }
    vk32_copy((char *)tmp, (const char *)libs, (int)bytes);
    VkGraphicsPipelineLibraryFlagsEXT out = 0;
    pthread_mutex_lock(&vk32_gpl_lock);
    auto *m = vk32_gpl_map();
    for (uint32_t i = 0; i < n; i++) {
        auto it = m->find({ dev, (uint64_t)tmp[i] });
        if (it != m->end()) out |= it->second;
    }
    pthread_mutex_unlock(&vk32_gpl_lock);
    if (tmp != stack_libs) free(tmp);
    return out;
}
static void vk32_gpl_parse_info(VkDevice dev, const char *w, vk32_arena *a, bool *is_lib_out, VkGraphicsPipelineLibraryFlagsEXT *direct_out, VkGraphicsPipelineLibraryFlagsEXT *total_out, bool *dyn_rend_found_out, bool *dyn_rend_has_ds_out, bool *dyn_rend_has_color_out)
{
    static_assert(offsetof(VkPipelineCreateFlags2CreateInfo, flags) == 8, "VkPipelineCreateFlags2CreateInfo.flags");
    static_assert(offsetof(VkGraphicsPipelineLibraryCreateInfoEXT, flags) == 8, "VkGraphicsPipelineLibraryCreateInfoEXT.flags");
    static_assert(offsetof(VkPipelineLibraryCreateInfoKHR, libraryCount) == 8, "VkPipelineLibraryCreateInfoKHR.libraryCount");
    static_assert(offsetof(VkPipelineLibraryCreateInfoKHR, pLibraries) == 12, "VkPipelineLibraryCreateInfoKHR.pLibraries");
    constexpr VkGraphicsPipelineLibraryFlagsEXT ALL_SUBSETS =
        VK_GRAPHICS_PIPELINE_LIBRARY_VERTEX_INPUT_INTERFACE_BIT_EXT |
        VK_GRAPHICS_PIPELINE_LIBRARY_PRE_RASTERIZATION_SHADERS_BIT_EXT |
        VK_GRAPHICS_PIPELINE_LIBRARY_FRAGMENT_SHADER_BIT_EXT |
        VK_GRAPHICS_PIPELINE_LIBRARY_FRAGMENT_OUTPUT_INTERFACE_BIT_EXT;

    NTSTATUS pst = 0;
    const vk32_base *pnext = NULL;
    VkPipelineCreateFlags flags = 0;
    if (!tt_probe_read_val((const vk32_base *const *)(w + 4), &pnext, &pst) ||
        !tt_probe_read_val((const VkPipelineCreateFlags *)(w + 8), &flags, &pst)) {
        if (a) a->oom = true;
        return;
    }

    VkPipelineCreateFlags2 flags64 = (VkPipelineCreateFlags2)flags;
    bool has_gpl = false;
    VkGraphicsPipelineLibraryFlagsEXT gpl_flags = 0, linked_flags = 0;
    bool dyn_rend_found = false, dyn_rend_has_ds = true, dyn_rend_has_color = true;
    int lim = 0;
    for (const vk32_base *p = pnext; p && lim < 256; lim++) {
        vk32_base hdr;
        if (!tt_probe_read_val(p, &hdr, &pst)) { if (a) a->oom = true; return; }
        if (hdr.sType == VK_STRUCTURE_TYPE_PIPELINE_CREATE_FLAGS_2_CREATE_INFO) {
            if (!tt_probe_read_val((const VkPipelineCreateFlags2 *)((const char *)p + 8), &flags64, &pst)) {
                if (a) a->oom = true;
                return;
            }
        } else if (hdr.sType == VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_LIBRARY_CREATE_INFO_EXT) {
            VkGraphicsPipelineLibraryCreateInfoEXT lib;
            if (!tt_probe_read_val((const VkGraphicsPipelineLibraryCreateInfoEXT *)p, &lib, &pst)) {
                if (a) a->oom = true;
                return;
            }
            has_gpl = true;
            gpl_flags = lib.flags;
        } else if (hdr.sType == VK_STRUCTURE_TYPE_PIPELINE_LIBRARY_CREATE_INFO_KHR) {
            VkPipelineLibraryCreateInfoKHR pl;
            if (!tt_probe_read_val((const VkPipelineLibraryCreateInfoKHR *)p, &pl, &pst)) {
                if (a) a->oom = true;
                return;
            }
            if (pl.libraryCount && pl.pLibraries) {
                linked_flags |= vk32_gpl_linked_flags(dev, pl.pLibraries, pl.libraryCount, a);
                if (a && a->oom) return;
            }
        } else if (hdr.sType == VK_STRUCTURE_TYPE_PIPELINE_RENDERING_CREATE_INFO) {
            VkPipelineRenderingCreateInfo rc;
            if (!tt_probe_read_range(p, sizeof rc, &pst)) {
                if (a) a->oom = true;
                return;
            }
            vk32_copy((char *)&rc, (const char *)p, sizeof rc);
            dyn_rend_found = true;
            dyn_rend_has_ds = rc.depthAttachmentFormat != VK_FORMAT_UNDEFINED || rc.stencilAttachmentFormat != VK_FORMAT_UNDEFINED;
            dyn_rend_has_color = rc.colorAttachmentCount > 0;
        }
        p = (const vk32_base *)hdr.pNext;
    }
    bool is_lib = (flags64 & VK_PIPELINE_CREATE_2_LIBRARY_BIT_KHR) != 0;
    VkGraphicsPipelineLibraryFlagsEXT direct;
    if (is_lib && has_gpl) direct = gpl_flags & ~linked_flags;
    else if (is_lib && linked_flags) direct = 0;
    else direct = ALL_SUBSETS & ~linked_flags;
    if (is_lib_out) *is_lib_out = is_lib;
    if (direct_out) *direct_out = direct;
    if (total_out) *total_out = direct | linked_flags;
    if (dyn_rend_found_out) *dyn_rend_found_out = dyn_rend_found;
    if (dyn_rend_has_ds_out) *dyn_rend_has_ds_out = dyn_rend_has_ds;
    if (dyn_rend_has_color_out) *dyn_rend_has_color_out = dyn_rend_has_color;
}
static void vk32_gpl_record(VkDevice dev, const char *w_infos, uint32_t count, const VkPipeline *pipes)
{
    if (!w_infos || !pipes || !count) return;
    unsigned stride = vk32_structs[VK32_S_VkGraphicsPipelineCreateInfo].wsize;
    NTSTATUS pst = 0;
    for (uint32_t i = 0; i < count; i++) {
        VkPipeline pipe = VK_NULL_HANDLE;
        if (!tt_probe_read_val(&pipes[i], &pipe, &pst)) break;
        if (pipe == VK_NULL_HANDLE) continue;
        bool is_lib = false;
        VkGraphicsPipelineLibraryFlagsEXT total = 0;
        vk32_arena tmp_ar; vk32_arena_init(&tmp_ar);
        vk32_gpl_parse_info(dev, w_infos + (size_t)i * stride, &tmp_ar, &is_lib, NULL, &total, NULL, NULL, NULL);
        if (tmp_ar.oom || !is_lib || !total) continue;
        pthread_mutex_lock(&vk32_gpl_lock);
        auto *m = vk32_gpl_map();
        (*m)[{ dev, (uint64_t)pipe }] = total;
        __atomic_store_n(&vk32_gpl_count, (uint32_t)m->size(), __ATOMIC_RELEASE);
        pthread_mutex_unlock(&vk32_gpl_lock);
    }
}
static void vk32_gpl_forget(VkDevice dev, VkPipeline p)
{
    if (p == VK_NULL_HANDLE || !__atomic_load_n(&vk32_gpl_count, __ATOMIC_ACQUIRE)) return;
    pthread_mutex_lock(&vk32_gpl_lock);
    auto *m = vk32_gpl_map();
    if (m->erase({ dev, (uint64_t)p }))
        __atomic_store_n(&vk32_gpl_count, (uint32_t)m->size(), __ATOMIC_RELEASE);
    pthread_mutex_unlock(&vk32_gpl_lock);
}
static void vk32_gpl_forget_device(VkDevice dev)
{
    if (!dev || !__atomic_load_n(&vk32_gpl_count, __ATOMIC_ACQUIRE)) return;
    pthread_mutex_lock(&vk32_gpl_lock);
    auto *m = vk32_gpl_map();
    for (auto it = m->begin(); it != m->end(); ) {
        if (it->first.dev == dev) it = m->erase(it);
        else ++it;
    }
    __atomic_store_n(&vk32_gpl_count, (uint32_t)m->size(), __ATOMIC_RELEASE);
    pthread_mutex_unlock(&vk32_gpl_lock);
}

static uint32_t vk32_gfx_pipe_active_mask(vk32_arena *a, const char *w)
{
    static_assert(offsetof(VkGraphicsPipelineCreateInfo, flags) == 8, "VkGraphicsPipelineCreateInfo.flags");
    static_assert(offsetof(VkGraphicsPipelineCreateInfo, stageCount) == 12, "VkGraphicsPipelineCreateInfo.stageCount");
    static_assert(offsetof(VkGraphicsPipelineCreateInfo, pStages) == 16, "VkGraphicsPipelineCreateInfo.pStages");
    static_assert(offsetof(VkGraphicsPipelineCreateInfo, pVertexInputState) == 20, "VkGraphicsPipelineCreateInfo.pVertexInputState");
    static_assert(offsetof(VkGraphicsPipelineCreateInfo, pInputAssemblyState) == 24, "VkGraphicsPipelineCreateInfo.pInputAssemblyState");
    static_assert(offsetof(VkGraphicsPipelineCreateInfo, pTessellationState) == 28, "VkGraphicsPipelineCreateInfo.pTessellationState");
    static_assert(offsetof(VkGraphicsPipelineCreateInfo, pViewportState) == 32, "VkGraphicsPipelineCreateInfo.pViewportState");
    static_assert(offsetof(VkGraphicsPipelineCreateInfo, pRasterizationState) == 36, "VkGraphicsPipelineCreateInfo.pRasterizationState");
    static_assert(offsetof(VkGraphicsPipelineCreateInfo, pMultisampleState) == 40, "VkGraphicsPipelineCreateInfo.pMultisampleState");
    static_assert(offsetof(VkGraphicsPipelineCreateInfo, pDepthStencilState) == 44, "VkGraphicsPipelineCreateInfo.pDepthStencilState");
    static_assert(offsetof(VkGraphicsPipelineCreateInfo, pColorBlendState) == 48, "VkGraphicsPipelineCreateInfo.pColorBlendState");
    static_assert(offsetof(VkGraphicsPipelineCreateInfo, pDynamicState) == 52, "VkGraphicsPipelineCreateInfo.pDynamicState");
    static_assert(offsetof(VkGraphicsPipelineCreateInfo, renderPass) == 64, "VkGraphicsPipelineCreateInfo.renderPass");
    static_assert(offsetof(VkPipelineShaderStageCreateInfo, stage) == 12, "VkPipelineShaderStageCreateInfo.stage");

    NTSTATUS pst = 0;
    if (!tt_probe_read_range(w, vk32_structs[VK32_S_VkGraphicsPipelineCreateInfo].wsize, &pst)) {
        a->oom = true;
        return 0;
    }

    uint32_t stage_count = 0;
    const char *stages_ptr = NULL;
    const VkPipelineRasterizationStateCreateInfo *rast = NULL;
    const VkPipelineDynamicStateCreateInfo *dyn = NULL;
    VkRenderPass render_pass = VK_NULL_HANDLE;
    memcpy(&stage_count, w + 12, sizeof stage_count);
    memcpy(&stages_ptr, w + 16, sizeof stages_ptr);
    memcpy(&rast, w + 36, sizeof rast);
    memcpy(&dyn, w + 52, sizeof dyn);
    memcpy(&render_pass, w + 64, sizeof render_pass);

    VkGraphicsPipelineLibraryFlagsEXT direct = 0;
    bool dyn_rend_found = false, dyn_rend_has_ds = true, dyn_rend_has_color = true;
    vk32_gpl_parse_info(vk32_cur_dev, w, a, NULL, &direct, NULL, &dyn_rend_found, &dyn_rend_has_ds, &dyn_rend_has_color);
    if (a->oom) return 0;
    bool has_vi = (direct & VK_GRAPHICS_PIPELINE_LIBRARY_VERTEX_INPUT_INTERFACE_BIT_EXT) != 0;
    bool has_prerast = (direct & VK_GRAPHICS_PIPELINE_LIBRARY_PRE_RASTERIZATION_SHADERS_BIT_EXT) != 0;
    bool has_frag = (direct & VK_GRAPHICS_PIPELINE_LIBRARY_FRAGMENT_SHADER_BIT_EXT) != 0;
    bool has_fo = (direct & VK_GRAPHICS_PIPELINE_LIBRARY_FRAGMENT_OUTPUT_INTERFACE_BIT_EXT) != 0;

    VkShaderStageFlags stage_bits = 0;
    if ((has_prerast || has_frag) && stages_ptr && stage_count) {
        if (stage_count > 4096u) { a->oom = true; return 0; }
        unsigned stride = vk32_structs[VK32_S_VkPipelineShaderStageCreateInfo].wsize;
        size_t stages_bytes = 0;
        if (__builtin_mul_overflow((size_t)stage_count, (size_t)stride, &stages_bytes) ||
            !tt_probe_read_range(stages_ptr, stages_bytes, &pst)) {
            a->oom = true;
            return 0;
        }
        for (uint32_t k = 0; k < stage_count; k++) {
            VkShaderStageFlagBits st_bit = (VkShaderStageFlagBits)0;
            if (!tt_probe_read_val((const VkShaderStageFlagBits *)(stages_ptr + (size_t)k * stride + 12), &st_bit, &pst)) {
                a->oom = true;
                return 0;
            }
            stage_bits |= (VkShaderStageFlags)st_bit;
        }
    }
    bool dyn_raster_discard = false, dyn_vertex_input = false;
    if (dyn) {
        VkPipelineDynamicStateCreateInfo dyn_copy;
        if (!tt_probe_read_range(dyn, sizeof dyn_copy, &pst)) { a->oom = true; return 0; }
        vk32_copy((char *)&dyn_copy, (const char *)dyn, sizeof dyn_copy);
        if (dyn_copy.dynamicStateCount && dyn_copy.pDynamicStates) {
            if (dyn_copy.dynamicStateCount > 4096u) { a->oom = true; return 0; }
            size_t dyn_bytes = 0;
            if (__builtin_mul_overflow((size_t)dyn_copy.dynamicStateCount, sizeof(VkDynamicState), &dyn_bytes) ||
                !tt_probe_read_range(dyn_copy.pDynamicStates, dyn_bytes, &pst)) {
                a->oom = true;
                return 0;
            }
            for (uint32_t k = 0; k < dyn_copy.dynamicStateCount; k++) {
                VkDynamicState ds = (VkDynamicState)0;
                if (!tt_probe_read_val(&dyn_copy.pDynamicStates[k], &ds, &pst)) { a->oom = true; return 0; }
                if (ds == VK_DYNAMIC_STATE_RASTERIZER_DISCARD_ENABLE) dyn_raster_discard = true;
                else if (ds == VK_DYNAMIC_STATE_VERTEX_INPUT_EXT) dyn_vertex_input = true;
            }
        }
    }
    bool has_mesh = (stage_bits & (VK_SHADER_STAGE_MESH_BIT_EXT | VK_SHADER_STAGE_MESH_BIT_NV)) != 0;
    bool has_tess = (stage_bits & (VK_SHADER_STAGE_TESSELLATION_CONTROL_BIT | VK_SHADER_STAGE_TESSELLATION_EVALUATION_BIT)) != 0;
    bool rast_discard_static = false;
    if (has_prerast && rast && !dyn_raster_discard) {
        VkBool32 discard;
        if (!tt_probe_read_val(&rast->rasterizerDiscardEnable, &discard, &pst)) { a->oom = true; return 0; }
        rast_discard_static = discard != 0;
    }

    uint32_t mask = 0;
    if (has_vi && !has_mesh && !dyn_vertex_input) mask |= 1u << 0;  /* pVertexInputState (20) */
    if (has_vi && !has_mesh) mask |= 1u << 1;                       /* pInputAssemblyState (24) */
    if (has_prerast && has_tess) mask |= 1u << 2;                   /* pTessellationState (28) */
    if (has_prerast && !rast_discard_static) mask |= 1u << 3;       /* pViewportState (32) */
    if (has_prerast) mask |= 1u << 4;                               /* pRasterizationState (36) */
    if ((has_frag || has_fo) && !rast_discard_static) mask |= 1u << 5; /* pMultisampleState (40) */
    if (has_frag && !rast_discard_static && (render_pass != VK_NULL_HANDLE || !dyn_rend_found || dyn_rend_has_ds))
        mask |= 1u << 6;                                            /* pDepthStencilState (44) */
    if (has_fo && !rast_discard_static && (render_pass != VK_NULL_HANDLE || !dyn_rend_found || dyn_rend_has_color))
        mask |= 1u << 7;                                            /* pColorBlendState (48) */
    mask |= 1u << 8;                                                /* pDynamicState (52): always NULL or valid per spec */
    if (has_prerast || has_frag) mask |= 1u << 9;                   /* stageCount (12) & pStages (16) */
    return mask;
}

/* One entry of a member program. h is not cleared beforehand: every entry writes all its host bytes, the pointers and
 * counts the driver must not see as NULL and 0, and the generator proves that the entries cover the structure. Counts and
 * discriminators are read from h, where an earlier entry put them: the program may be writing them again meanwhile. */
static inline __attribute__((always_inline)) void vk32_in_step(vk32_arena *a, int s, const vk32_member *m, const char *w, char *h, int depth, bool walk_pnext, uint32_t gfx_mask)
{
    char *to = h + m->hoff;
    const char *from = w + m->woff;
    void *wptr = NULL, *hptr = NULL;
    uint32_t cnt = 1;
    switch (m->kind) {
    case VK32_COPY:
        if ((s == VK32_S_VkWriteDescriptorSet && !vk32_write_desc_ptr_active(h, m->woff)) ||
            (s == VK32_S_VkGraphicsPipelineCreateInfo && m->woff == 12 && !(gfx_mask & (1u << 9)))) vk32_clear(to, m->n);
        else vk32_copy(to, from, m->n);
        break;
    case VK32_INLINE: {
        const vk32_struct *e = &vk32_structs[m->aux];
        for (int k = 0; k < m->n; k++) vk32_conv_in(a, m->aux, from + k * e->wsize, to + k * e->hsize, depth + 1, true);
        break;
    }
    case VK32_PTR:
    case VK32_OUTPTR: {
        bool active = true;
        if (s == VK32_S_VkWriteDescriptorSet) active = vk32_write_desc_ptr_active(h, m->woff);
        if (s == VK32_S_VkGraphicsPipelineCreateInfo) {
            if (m->woff == 16) active = gfx_mask & (1u << 9);
            else if (m->woff >= 20 && m->woff <= 52) active = gfx_mask & (1u << ((m->woff - 20) / 4));
        }
        if (active) {
            if (m->count_hoff >= 0) memcpy(&cnt, h + m->count_hoff, sizeof cnt);
            memcpy(&wptr, from, sizeof wptr);
            hptr = vk32_in_d(a, m->aux, wptr, cnt, depth + 1);
        }
        memcpy(to, &hptr, sizeof hptr);
        break;
    }
    case VK32_PPTR: {
        void *const *pp = NULL;
        memcpy(&pp, from, sizeof pp);
        if (m->count_hoff >= 0) memcpy(&cnt, h + m->count_hoff, sizeof cnt);
        void **hp = NULL;
        if (pp && cnt) {
            size_t bytes = 0;
            NTSTATUS pst = 0;
            if (!__builtin_mul_overflow((size_t)cnt, sizeof(void *), &bytes) &&
                tt_probe_read_range(pp, bytes, &pst))
                hp = (void **)vk32_alloc(a, bytes);
            else a->oom = true;
            if (hp) for (uint32_t k = 0; k < cnt && !a->oom; k++) hp[k] = vk32_in_d(a, m->aux, pp[k], 1, depth + 1);
        }
        memcpy(to, &hp, sizeof hp);
        break;
    }
    case VK32_PNEXT:
        if (walk_pnext) memcpy(&wptr, from, sizeof wptr);
        if (wptr) hptr = vk32_chain_in(a, wptr, depth);
        memcpy(to, &hptr, sizeof hptr);
        break;
    case VK32_UNION: {
        int32_t disc;
        memcpy(&disc, h + m->count_hoff, sizeof disc);
        vk32_clear(to, m->n);   /* what the arm leaves, or all of it for an unknown discriminator */
        const vk32_union *u = &vk32_unions[m->aux];
        for (int k = 0; k < u->n; k++) {
            const vk32_union_arm *arm = &vk32_union_arms[u->first + k];
            if (arm->disc != disc) continue;
            switch (arm->kind) {
            case VK32_COPY: vk32_copy(to, from, arm->n); break;
            case VK32_INLINE: vk32_conv_in(a, arm->aux, from, to, depth + 1, true); break;
            case VK32_PTR:
            case VK32_OUTPTR:
                memcpy(&wptr, from, sizeof wptr);
                hptr = vk32_in_d(a, arm->aux, wptr, 1, depth + 1);
                memcpy(to, &hptr, sizeof hptr);
                break;
            }
            break;
        }
        break;
    }
    case VK32_THUNK: vk32_copy4(to, from); break;   /* the thunk converts it; the way back leaves it like every pointer */
    case VK32_BYTES: vk32_copy_bytes(to, from, m->n); break;
    case VK32_ZERO: vk32_copy_bytes(to, NULL, m->n); break;
    }
}
static void vk32_conv_in(vk32_arena *a, int s, const char *w, char *h, int depth, bool walk_pnext)
{
    const vk32_struct *st = &vk32_structs[s];
    if (depth >= 64) { vk32_clear(h, (int)st->hsize); return; }
    uint32_t gfx_mask = s == VK32_S_VkGraphicsPipelineCreateInfo ? vk32_gfx_pipe_active_mask(a, w) : ~0u;
    if (a->oom) return;   /* the call fails without the host seeing h */
    for (int i = 0; i < st->nm; i++) vk32_in_step(a, s, &vk32_members[st->first + i], w, h, depth, walk_pnext, gfx_mask);
}
/* The structures of nearly every call of a frame: the same steps written out by the compiler instead of interpreted. */
#define VK32_HOT(X) X(VkWriteDescriptorSet) X(VkDescriptorImageInfo) X(VkDependencyInfo) X(VkMemoryBarrier2) X(VkBufferMemoryBarrier2) \
    X(VkImageMemoryBarrier2) X(VkRenderingInfo) X(VkRenderingAttachmentInfo) X(VkSubmitInfo2) X(VkSemaphoreSubmitInfo) X(VkCommandBufferSubmitInfo) \
    X(VkCopyBufferInfo2) X(VkBufferCopy2) X(VkCopyBufferToImageInfo2) X(VkBufferImageCopy2) /* DXVK with descriptor heaps or buffers: */ \
    X(VkPushDataInfoEXT) X(VkResourceDescriptorInfoEXT) X(VkImageDescriptorInfoEXT) X(VkImageViewCreateInfo) X(VkDescriptorGetInfoEXT) X(VkDescriptorAddressInfoEXT)
template <int S, int... I>
static inline __attribute__((always_inline)) void vk32_in_hot(vk32_arena *a, const char *w, char *h, int depth, std::integer_sequence<int, I...>)
{
    (vk32_in_step(a, S, &vk32_members[vk32_structs[S].first + I], w, h, depth, true, ~0u), ...);
}
static void *vk32_in_d(vk32_arena *a, int s, const void *win, uint32_t count, int depth)
{
    if (!win || !count) return (void *)win;
    if (depth >= 64) return NULL;
    const vk32_struct *st = &vk32_structs[s];
    size_t wbytes = 0, bytes = 0;
    NTSTATUS pst = 0;
    if (__builtin_mul_overflow((size_t)st->wsize, (size_t)count, &wbytes) ||
        __builtin_mul_overflow((size_t)st->hsize, (size_t)count, &bytes) ||
        !tt_probe_read_range(win, wbytes, &pst)) {
        a->oom = true;
        return NULL;
    }
    char *h = (char *)vk32_alloc(a, bytes);
    if (!h) return NULL;
    const char *w = (const char *)win;
    switch (s) {
#define VK32_HOT_CASE(n) case VK32_S_##n: \
        for (uint32_t i = 0; i < count && !a->oom; i++) \
            vk32_in_hot<VK32_S_##n>(a, w + i * vk32_structs[VK32_S_##n].wsize, h + i * vk32_structs[VK32_S_##n].hsize, depth, \
                                    std::make_integer_sequence<int, vk32_structs[VK32_S_##n].nm>()); \
        break;
    VK32_HOT(VK32_HOT_CASE)
    default:
        for (uint32_t i = 0; i < count && !a->oom; i++) vk32_conv_in(a, s, w + i * st->wsize, h + i * st->hsize, depth, true);
    }
    return h;
}
static void *vk32_in(vk32_arena *a, int s, const void *win, uint32_t count)
{
    return vk32_in_d(a, s, win, count, 0);
}
static void vk32_out_d(int s, void *win, const void *host, uint32_t count, int depth);
static void vk32_conv_out(int s, char *w, const char *h, int depth = 0, bool walk_pnext = true)
{
    if (depth >= 64) return;
    const vk32_struct *st = &vk32_structs[s];
    /* convert non-const struct array pointers before VK32_COPY overwrites caller capacity counts */
    for (int i = 0; i < st->nm; i++) {
        const vk32_member *m = &vk32_members[st->first + i];
        if (m->kind != VK32_OUTPTR) continue;
        void *wp = NULL;
        const void *hp = NULL;
        memcpy(&wp, w + m->woff, sizeof wp);
        memcpy(&hp, h + m->hoff, sizeof hp);
        if (!wp || !hp) continue;
        uint32_t cnt = 1;
        if (m->count_woff >= 0 && m->count_hoff >= 0) {
            uint32_t wcap = 0, hcnt = 0;
            memcpy(&wcap, w + m->count_woff, sizeof wcap);
            memcpy(&hcnt, h + m->count_hoff, sizeof hcnt);
            cnt = hcnt < wcap ? hcnt : wcap;
        }
        if (cnt) vk32_out_d(m->aux, wp, hp, cnt, depth + 1);
    }
    for (int i = 0; i < st->nm; i++) {
        const vk32_member *m = &vk32_members[st->first + i];
        switch (m->kind) {
        case VK32_COPY: vk32_copy(w + m->woff, h + m->hoff, m->n); break;
        case VK32_BYTES: vk32_copy_bytes(w + m->woff, h + m->hoff, m->n); break;
        case VK32_INLINE: {
            const vk32_struct *e = &vk32_structs[m->aux];
            for (int k = 0; k < m->n; k++) vk32_conv_out(m->aux, w + m->woff + k * e->wsize, h + m->hoff + k * e->hsize, depth + 1, true);
            break;
        }
        case VK32_PNEXT: {   /* pair the chains by sType iteratively (cap 1024); nodes the host never saw are skipped */
            if (!walk_pnext) break;
            vk32_base *wn = NULL;
            const vk32_base *hn = NULL;
            memcpy(&wn, w + m->woff, sizeof wn);
            memcpy(&hn, h + m->hoff, sizeof hn);
            int wsteps = 0;
            for (int steps = 0; wn && hn && steps < 1024; steps++) {
                while (wn && wn->sType != hn->sType && wsteps < 1024) { wn = (vk32_base *)wn->pNext; wsteps++; }
                if (!wn || wsteps >= 1024) break;
                int t = vk32_lookup(hn->sType, NULL);
                if (t >= 0) vk32_conv_out(t, (char *)wn, (const char *)hn, depth + 1, false);
                wn = (vk32_base *)wn->pNext;
                hn = (const vk32_base *)hn->pNext;
                wsteps++;
            }
            break;
        }
        case VK32_UNION: {
            int32_t disc;
            memcpy(&disc, h + m->count_hoff, sizeof disc);
            const vk32_union *u = &vk32_unions[m->aux];
            for (int k = 0; k < u->n; k++) {
                const vk32_union_arm *arm = &vk32_union_arms[u->first + k];
                if (arm->disc != disc) continue;
                switch (arm->kind) {
                case VK32_COPY: vk32_copy(w + m->woff, h + m->hoff, arm->n); break;
                case VK32_INLINE: vk32_conv_out(arm->aux, w + m->woff, h + m->hoff, depth + 1, true); break;
                case VK32_OUTPTR: {
                    void *wp = NULL;
                    const void *hp = NULL;
                    memcpy(&wp, w + m->woff, sizeof wp);
                    memcpy(&hp, h + m->hoff, sizeof hp);
                    if (wp && hp) vk32_out_d(arm->aux, wp, hp, 1, depth + 1);
                    break;
                }
                default: break;
                }
                break;
            }
            break;
        }
        default: break;   /* pointers the caller passed stay */
        }
    }
}
static void vk32_out_d(int s, void *win, const void *host, uint32_t count, int depth)
{
    if (!win || !host || win == host || depth >= 64) return;
    const vk32_struct *st = &vk32_structs[s];
    for (uint32_t i = 0; i < count; i++) vk32_conv_out(s, (char *)win + i * st->wsize, (const char *)host + i * st->hsize, depth, true);
}
static void vk32_out(int s, void *win, const void *host, uint32_t count)
{
    vk32_out_d(s, win, host, count, 0);
}
static void vk32_conv_to_win(vk32_arena *a, int s, char *w, const char *h, int depth = 0, bool walk_pnext = true);
static void *vk32_to_win_d(vk32_arena *a, int s, const void *host, uint32_t count, int depth);
static void *vk32_chain_to_win(vk32_arena *a, const void *h, int depth = 0)
{
    if (depth >= 64) return NULL;
    void *head = NULL;
    void **tail = &head;
    int steps = 0;
    for (const vk32_base *n = (const vk32_base *)h; n && steps < 1024; n = (const vk32_base *)n->pNext, steps++) {
        int s = vk32_lookup(n->sType, a);
        if (s < 0) continue;
        char *w = (char *)vk32_alloc(a, vk32_structs[s].wsize);
        if (!w) return head;
        vk32_conv_to_win(a, s, w, (const char *)n, depth + 1, false);
        *(void **)(w + 4) = NULL;
        *tail = w;
        tail = (void **)(w + 4);
    }
    return head;
}
static void vk32_conv_to_win(vk32_arena *a, int s, char *w, const char *h, int depth, bool walk_pnext)
{
    if (depth >= 64) return;
    const vk32_struct *st = &vk32_structs[s];
    vk32_clear(w, (int)st->wsize);
    for (int i = 0; i < st->nm; i++) {
        const vk32_member *m = &vk32_members[st->first + i];
        switch (m->kind) {
        case VK32_COPY: vk32_copy(w + m->woff, h + m->hoff, m->n); break;
        case VK32_BYTES: vk32_copy_bytes(w + m->woff, h + m->hoff, m->n); break;
        case VK32_INLINE: {
            const vk32_struct *e = &vk32_structs[m->aux];
            for (int k = 0; k < m->n; k++) vk32_conv_to_win(a, m->aux, w + m->woff + k * e->wsize, h + m->hoff + k * e->hsize, depth + 1, true);
            break;
        }
        case VK32_PTR:
        case VK32_OUTPTR: {
            uint32_t cnt = 1;
            if (m->count_hoff >= 0) memcpy(&cnt, h + m->count_hoff, sizeof cnt);
            void *hptr = NULL;
            memcpy(&hptr, h + m->hoff, sizeof hptr);
            void *wptr = vk32_to_win_d(a, m->aux, hptr, cnt, depth + 1);
            memcpy(w + m->woff, &wptr, sizeof wptr);
            break;
        }
        case VK32_PPTR: {
            void *const *pp = NULL;
            memcpy(&pp, h + m->hoff, sizeof pp);
            uint32_t cnt = 1;
            if (m->count_hoff >= 0) memcpy(&cnt, h + m->count_hoff, sizeof cnt);
            void **wp = NULL;
            if (pp && cnt) {
                size_t bytes = 0;
                if (!__builtin_mul_overflow((size_t)cnt, sizeof(void *), &bytes))
                    wp = (void **)vk32_alloc(a, bytes);
                else a->oom = true;
                if (wp) for (uint32_t k = 0; k < cnt; k++) wp[k] = vk32_to_win_d(a, m->aux, pp[k], 1, depth + 1);
            }
            void *outp = pp ? (void *)wp : NULL;
            memcpy(w + m->woff, &outp, sizeof outp);
            break;
        }
        case VK32_PNEXT: {
            void *hptr = NULL;
            if (walk_pnext) memcpy(&hptr, h + m->hoff, sizeof hptr);
            void *wptr = walk_pnext ? vk32_chain_to_win(a, hptr, depth) : NULL;
            memcpy(w + m->woff, &wptr, sizeof wptr);
            break;
        }
        case VK32_UNION: {
            int32_t disc;
            memcpy(&disc, h + m->count_hoff, sizeof disc);
            const vk32_union *u = &vk32_unions[m->aux];
            for (int k = 0; k < u->n; k++) {
                const vk32_union_arm *arm = &vk32_union_arms[u->first + k];
                if (arm->disc != disc) continue;
                switch (arm->kind) {
                case VK32_COPY: vk32_copy(w + m->woff, h + m->hoff, arm->n); break;
                case VK32_INLINE: vk32_conv_to_win(a, arm->aux, w + m->woff, h + m->hoff, depth + 1, true); break;
                case VK32_PTR:
                case VK32_OUTPTR: {
                    void *hptr = NULL;
                    memcpy(&hptr, h + m->hoff, sizeof hptr);
                    void *wptr = vk32_to_win_d(a, arm->aux, hptr, 1, depth + 1);
                    memcpy(w + m->woff, &wptr, sizeof wptr);
                    break;
                }
                }
                break;
            }
            break;
        }
        }
    }
}
static void *vk32_to_win_d(vk32_arena *a, int s, const void *host, uint32_t count, int depth)
{
    if (!host || !count) return (void *)host;
    if (depth >= 64) return NULL;
    const vk32_struct *st = &vk32_structs[s];
    size_t bytes = 0;
    if (__builtin_mul_overflow((size_t)st->wsize, (size_t)count, &bytes)) { a->oom = true; return NULL; }
    char *w = (char *)vk32_alloc(a, bytes);
    if (!w) return NULL;
    for (uint32_t i = 0; i < count; i++) vk32_conv_to_win(a, s, w + i * st->wsize, (const char *)host + i * st->hsize, depth, true);
    return w;
}
static void *vk32_to_win(vk32_arena *a, int s, const void *host, uint32_t count)
{
    return vk32_to_win_d(a, s, host, count, 0);
}
#endif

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
static inline uint32_t vk32_read_out_u32(vk32_arena *a, uint32_t *p);
static void *vk32_in(vk32_arena *a, int s, const void *win, uint32_t count);
static void *vk32_in_out(vk32_arena *a, int s, void *win, uint32_t count);
static void vk32_out(int s, void *win, const void *host, uint32_t count);
static void *vk32_to_win(vk32_arena *a, int s, const void *host, uint32_t count);
static __thread VkDevice vk32_cur_dev;
static void vk32_gpl_record(VkDevice dev, const VkGraphicsPipelineCreateInfo *infos, uint32_t count, const VkPipeline *pipes);
static void vk32_gpl_forget(VkDevice dev, VkPipeline p);
static void vk32_gpl_forget_device(VkDevice dev);
static void vk32_cb_record(VkDevice dev, const VkCommandBufferAllocateInfo *ai, const VkCommandBuffer *cbs);
static void vk32_cb_forget(uint32_t count, const VkCommandBuffer *cbs);
static void vk32_cb_forget_pool(VkDevice dev, VkCommandPool pool);
static void vk32_cb_forget_device(VkDevice dev);
static bool vk32_cb_is_secondary(VkCommandBuffer cb);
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
/* sType -> struct index: sorted on first use (n embedded in table so publication is a single atomic pointer) */
typedef struct { int stype, s; } vk32_stype_ent;
typedef struct { int n; vk32_stype_ent ents[VK32_NSTRUCTS]; } vk32_stype_tab;
static vk32_stype_tab *vk32_stypes;
static int vk32_cmp(const void *x, const void *y) { int a = ((const vk32_stype_ent *)x)->stype, b = ((const vk32_stype_ent *)y)->stype; return a < b ? -1 : a > b; }
static int vk32_lookup(VkStructureType t, vk32_arena *a)   /* a: optional, flagged on out of memory */
{
    vk32_stype_tab *tab = __atomic_load_n(&vk32_stypes, __ATOMIC_ACQUIRE);
    if (!tab) {
        vk32_stype_tab *nt = (vk32_stype_tab *)malloc(sizeof *nt);
        if (!nt) { if (a) a->oom = true; return -1; }
        int n = 0;
        for (int i = 0; i < VK32_NSTRUCTS; i++) if (vk32_structs[i].stype != -1) nt->ents[n++] = { vk32_structs[i].stype, i };
        qsort(nt->ents, (size_t)n, sizeof nt->ents[0], vk32_cmp);
        nt->n = n;
        vk32_stype_tab *expected = NULL;
        if (!__atomic_compare_exchange_n(&vk32_stypes, &expected, nt, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) free(nt);
        tab = __atomic_load_n(&vk32_stypes, __ATOMIC_ACQUIRE);
    }
    int lo = 0, hi = tab->n - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (tab->ents[mid].stype == (int)t) return tab->ents[mid].s;
        if (tab->ents[mid].stype < (int)t) lo = mid + 1; else hi = mid - 1;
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
/* Fault-safe 4-byte / 1-byte guest stores for vk32_conv_out without rep movs/stos (SIB-H16A-VK32OUT):
 * if a guest page becomes read-only or unmapped after vk32_in_out, return false cleanly so the thunk runs vk32_arena_free. */
static inline __attribute__((always_inline)) bool vk32_poke_u8(char *to, uint8_t v)
{
    __asm__ goto("1: movb %1, (%0)\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                 : : "r"(to), "q"(v) : "memory" : fault);
    return true;
fault:
    return false;
}
static inline __attribute__((always_inline)) bool vk32_poke_copy(char *to, const char *from, int n)
{
    for (int i = 0; i < n; i += 4) {
        uint32_t v;
        memcpy(&v, from + i, sizeof v);
        __asm__("" : "+r"(v));
        if (!tt_poke((uint32_t *)(to + i), v)) return false;
    }
    return true;
}
static inline __attribute__((always_inline)) bool vk32_poke_bytes(char *to, const char *from, int n)
{
    for (int i = 0; i < n; i++) {
        uint8_t v = from ? (uint8_t)from[i] : 0;
        __asm__("" : "+q"(v));
        if (!vk32_poke_u8(to + i, v)) return false;
    }
    return true;
}
static inline __attribute__((always_inline)) bool vk32_peek_copy(char *to, const char *from, int n)
{
    if (__builtin_constant_p(n)) {
#pragma GCC unroll 32
        for (int i = 0; i < n; i += 4) {
            uint32_t v;
            if (!tt_peek_u32(from + i, &v)) return false;
            __asm__("" : "+r"(v));
            memcpy(to + i, &v, sizeof v);
        }
        return true;
    }
    for (int i = 0; i < n; i += 4) {
        uint32_t v;
        if (!tt_peek_u32(from + i, &v)) return false;
        __asm__("" : "+r"(v));
        memcpy(to + i, &v, sizeof v);
    }
    return true;
}
static inline __attribute__((always_inline)) bool vk32_peek_bytes(char *to, const char *from, int n)
{
    for (int i = 0; i < n; i++) {
        uint8_t v = 0;
        if (from && !tt_peek_u8(from + i, &v)) return false;
        __asm__("" : "+q"(v));
        to[i] = (char)v;
    }
    return true;
}
static void vk32_conv_in(vk32_arena *a, int s, const char *w, char *h, int depth = 0, bool walk_pnext = true);
static void *vk32_in_d(vk32_arena *a, int s, const void *win, uint32_t count, int depth);
static void *vk32_chain_in(vk32_arena *a, const void *w, int depth = 0)
{
    if (depth >= 64) { a->oom = true; return NULL; }
    void *head = NULL;
    void **tail = &head;
    NTSTATUS pst = 0;
    const vk32_base *n = (const vk32_base *)w;
    const vk32_base *slow = n;
    bool advance_slow = false;
    while (n) {
        uint32_t wstype = 0;
        void *wnext = NULL;
        if (!tt_peek_u32(&n->sType, &wstype) || !tt_peek_ptr(&n->pNext, &wnext)) { a->oom = true; return head; }
        vk32_base hdr = { (VkStructureType)wstype, wnext };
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
        int s = -1;
        if (win32_sz) {
            /* All Win32-only pNext structs above contain only 32-bit fields (sType, pointers,
             * uint32_t) with identical layout on Windows i386 and Linux i386; preserve them
             * for tt_vk_special_*. */
            if (!tt_probe_read_range(n, win32_sz, &pst)) { a->oom = true; return head; }
            h = (char *)vk32_alloc(a, win32_sz);
            if (!h) return head;
            if (!vk32_peek_copy(h, (const char *)n, (int)win32_sz)) { a->oom = true; return head; }
        } else {
            s = vk32_lookup(hdr.sType, a);
            if (s >= 0) {
                if (!tt_probe_read_range(n, vk32_structs[s].wsize, &pst)) { a->oom = true; return head; }
                h = (char *)vk32_alloc(a, vk32_structs[s].hsize);
                if (!h) return head;
                vk32_conv_in(a, s, (const char *)n, h, depth + 1, false);
                if (a->oom) return head;
            }
        }
        if (h) {
            *(VkStructureType *)h = hdr.sType;   /* the one h was made for: the program may have written another meanwhile */
            *tail = h;
            if (s == VK32_S_VkGraphicsPipelineCreateInfo) return head;   /* has converted the nodes behind it */
            *(void **)(h + 4) = NULL;
            tail = (void **)(h + 4);
        }
        n = (const vk32_base *)hdr.pNext;
        if (n && n == slow) { a->oom = true; return head; } /* cycle */
        if (advance_slow && slow) {
            void *snext = NULL;
            if (!tt_peek_ptr(&slow->pNext, &snext)) { a->oom = true; return head; }
            slow = (const vk32_base *)snext;
            if (n && n == slow) { a->oom = true; return head; } /* cycle */
        }
        advance_slow = !advance_slow;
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

struct vk32_gpl_key {
    VkDevice dev;
    uint64_t pipe;
    bool operator==(const vk32_gpl_key &o) const { return dev == o.dev && pipe == o.pipe; }
};
static inline uint64_t vk32_gpl_mix(VkDevice dev, uint64_t pipe)
{
    uint64_t h = pipe ^ ((uint64_t)(uintptr_t)dev * 0x9E3779B97F4A7C15ull);
    h ^= h >> 33; h *= 0xff51afd7ed558ccdull; h ^= h >> 33;
    return h;
}
struct vk32_gpl_key_hash {
    size_t operator()(const vk32_gpl_key &k) const { return (size_t)vk32_gpl_mix(k.dev, k.pipe); }
};
static constexpr uint32_t VK32_GPL_SHARDS = 16u;
static inline uint32_t vk32_gpl_shard_idx(uint64_t h) { return (uint32_t)(h & (VK32_GPL_SHARDS - 1u)); }
static inline uint64_t vk32_gpl_bloom_bits(uint64_t h) { return (1ull << ((h >> 4) & 63u)) | (1ull << ((h >> 10) & 63u)); }
using vk32_gpl_table = std::unordered_map<vk32_gpl_key, VkGraphicsPipelineLibraryFlagsEXT, vk32_gpl_key_hash>;
struct alignas(64) vk32_gpl_shard {
    pthread_rwlock_t lock = PTHREAD_RWLOCK_INITIALIZER;
    uint64_t bloom = 0;
    uint32_t count = 0;
    vk32_gpl_table *tbl = nullptr;
};
static vk32_gpl_shard vk32_gpl_shards[VK32_GPL_SHARDS];
alignas(64) static uint32_t vk32_gpl_count;
static vk32_gpl_table *vk32_gpl_map(vk32_gpl_shard &sh, bool create)
{
    if (!sh.tbl && create) sh.tbl = new (std::nothrow) vk32_gpl_table();
    return sh.tbl;
}
/* What a pipeline is a library of, and what the states say that its state pointers depend on. From the converted structure: the
 * program's own may change while it is asked, and after the driver's call. */
typedef struct { bool is_lib, rendering, depth, color; VkGraphicsPipelineLibraryFlagsEXT direct, total; } vk32_gpl_info;
static vk32_gpl_info vk32_gpl_parse_info(VkDevice dev, const VkGraphicsPipelineCreateInfo *c)
{
    constexpr VkGraphicsPipelineLibraryFlagsEXT ALL_SUBSETS =
        VK_GRAPHICS_PIPELINE_LIBRARY_VERTEX_INPUT_INTERFACE_BIT_EXT |
        VK_GRAPHICS_PIPELINE_LIBRARY_PRE_RASTERIZATION_SHADERS_BIT_EXT |
        VK_GRAPHICS_PIPELINE_LIBRARY_FRAGMENT_SHADER_BIT_EXT |
        VK_GRAPHICS_PIPELINE_LIBRARY_FRAGMENT_OUTPUT_INTERFACE_BIT_EXT;
    vk32_gpl_info i = { false, false, true, true, 0, 0 };
    VkPipelineCreateFlags2 flags = c->flags;
    bool has_gpl = false;
    VkGraphicsPipelineLibraryFlagsEXT gpl_flags = 0, linked = 0;
    for (const vk32_base *p = (const vk32_base *)c->pNext; p; p = (const vk32_base *)p->pNext) {
        if (p->sType == VK_STRUCTURE_TYPE_PIPELINE_CREATE_FLAGS_2_CREATE_INFO) {
            flags = ((const VkPipelineCreateFlags2CreateInfo *)p)->flags;
        } else if (p->sType == VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_LIBRARY_CREATE_INFO_EXT) {
            has_gpl = true;
            gpl_flags = ((const VkGraphicsPipelineLibraryCreateInfoEXT *)p)->flags;
        } else if (p->sType == VK_STRUCTURE_TYPE_PIPELINE_LIBRARY_CREATE_INFO_KHR) {
            const VkPipelineLibraryCreateInfoKHR *l = (const VkPipelineLibraryCreateInfoKHR *)p;
            if (!l->pLibraries || !__atomic_load_n(&vk32_gpl_count, __ATOMIC_ACQUIRE)) continue;
            for (uint32_t k = 0; k < l->libraryCount; k++) {
                uint64_t pipe = (uint64_t)l->pLibraries[k];
                uint64_t h = vk32_gpl_mix(dev, pipe);
                vk32_gpl_shard &sh = vk32_gpl_shards[vk32_gpl_shard_idx(h)];
                if (!__atomic_load_n(&sh.count, __ATOMIC_ACQUIRE)) continue;
                uint64_t bits = vk32_gpl_bloom_bits(h);
                if ((__atomic_load_n(&sh.bloom, __ATOMIC_ACQUIRE) & bits) != bits) continue;
                pthread_rwlock_rdlock(&sh.lock);
                auto *m = vk32_gpl_map(sh, false);
                if (m) {
                    auto it = m->find({ dev, pipe });
                    if (it != m->end()) linked |= it->second;
                }
                pthread_rwlock_unlock(&sh.lock);
            }
        } else if (p->sType == VK_STRUCTURE_TYPE_PIPELINE_RENDERING_CREATE_INFO) {
            const VkPipelineRenderingCreateInfo *r = (const VkPipelineRenderingCreateInfo *)p;
            i.rendering = true;
            i.depth = r->depthAttachmentFormat != VK_FORMAT_UNDEFINED || r->stencilAttachmentFormat != VK_FORMAT_UNDEFINED;
            i.color = r->colorAttachmentCount > 0;
        }
    }
    i.is_lib = (flags & VK_PIPELINE_CREATE_2_LIBRARY_BIT_KHR) != 0;
    if (i.is_lib && has_gpl) i.direct = gpl_flags & ~linked;
    else if (i.is_lib && linked) i.direct = 0;
    else i.direct = ALL_SUBSETS & ~linked;
    i.total = i.direct | linked;
    return i;
}
static void vk32_gpl_record(VkDevice dev, const VkGraphicsPipelineCreateInfo *infos, uint32_t count, const VkPipeline *pipes)
{
    if (!infos || !pipes) return;
    struct rec { uint64_t pipe, h; VkGraphicsPipelineLibraryFlagsEXT flags; uint8_t shard; };
    NTSTATUS pst = 0;
    for (uint32_t off = 0; off < count; off += 64u) {
        rec batch[64];
        uint32_t lim = count - off < 64u ? count - off : 64u, got = 0, shard_mask = 0;
        bool bad = false;
        for (uint32_t i = 0; i < lim; i++) {
            VkPipeline pipe = VK_NULL_HANDLE;
            if (!tt_probe_read_val(&pipes[off + i], &pipe, &pst)) { bad = true; break; }
            if (pipe == VK_NULL_HANDLE) continue;
            vk32_gpl_info g = vk32_gpl_parse_info(dev, &infos[off + i]);
            if (!g.is_lib || !g.total) continue;
            uint64_t h = vk32_gpl_mix(dev, (uint64_t)pipe);
            uint32_t s = vk32_gpl_shard_idx(h);
            batch[got++] = { (uint64_t)pipe, h, g.total, (uint8_t)s };
            shard_mask |= 1u << s;
        }
        for (uint32_t sm = shard_mask; sm; sm &= sm - 1u) {
            uint32_t s = (uint32_t)__builtin_ctz(sm);
            vk32_gpl_shard &sh = vk32_gpl_shards[s];
            pthread_rwlock_wrlock(&sh.lock);
            auto *m = vk32_gpl_map(sh, true);
            if (m) {
                uint32_t old_sz = (uint32_t)m->size();
                uint64_t b = __atomic_load_n(&sh.bloom, __ATOMIC_RELAXED);
                for (uint32_t i = 0; i < got; i++) {
                    if (batch[i].shard != s) continue;
                    (*m)[{ dev, batch[i].pipe }] = batch[i].flags;
                    b |= vk32_gpl_bloom_bits(batch[i].h);
                }
                uint32_t new_sz = (uint32_t)m->size();
                __atomic_store_n(&sh.bloom, b, __ATOMIC_RELEASE);
                __atomic_store_n(&sh.count, new_sz, __ATOMIC_RELEASE);
                if (new_sz > old_sz) __atomic_fetch_add(&vk32_gpl_count, new_sz - old_sz, __ATOMIC_RELEASE);
            }
            pthread_rwlock_unlock(&sh.lock);
        }
        if (bad) break;
    }
}
static void vk32_gpl_forget(VkDevice dev, VkPipeline p)
{
    if (p == VK_NULL_HANDLE || !__atomic_load_n(&vk32_gpl_count, __ATOMIC_ACQUIRE)) return;
    uint64_t h = vk32_gpl_mix(dev, (uint64_t)p);
    vk32_gpl_shard &sh = vk32_gpl_shards[vk32_gpl_shard_idx(h)];
    if (!__atomic_load_n(&sh.count, __ATOMIC_ACQUIRE)) return;
    uint64_t bits = vk32_gpl_bloom_bits(h);
    if ((__atomic_load_n(&sh.bloom, __ATOMIC_ACQUIRE) & bits) != bits) return;
    pthread_rwlock_wrlock(&sh.lock);
    auto *m = vk32_gpl_map(sh, false);
    if (m && m->erase({ dev, (uint64_t)p })) {
        uint32_t sz = (uint32_t)m->size();
        if (!sz) __atomic_store_n(&sh.bloom, 0ull, __ATOMIC_RELEASE);
        __atomic_store_n(&sh.count, sz, __ATOMIC_RELEASE);
        __atomic_fetch_sub(&vk32_gpl_count, 1u, __ATOMIC_RELEASE);
    }
    pthread_rwlock_unlock(&sh.lock);
}
static void vk32_gpl_forget_device(VkDevice dev)
{
    if (!dev || !__atomic_load_n(&vk32_gpl_count, __ATOMIC_ACQUIRE)) return;
    for (uint32_t s = 0; s < VK32_GPL_SHARDS; s++) {
        vk32_gpl_shard &sh = vk32_gpl_shards[s];
        if (!__atomic_load_n(&sh.count, __ATOMIC_ACQUIRE)) continue;
        pthread_rwlock_wrlock(&sh.lock);
        auto *m = vk32_gpl_map(sh, false);
        if (m) {
            uint32_t old_sz = (uint32_t)m->size();
            uint64_t b = 0;
            for (auto it = m->begin(); it != m->end(); ) {
                if (it->first.dev == dev) it = m->erase(it);
                else { b |= vk32_gpl_bloom_bits(vk32_gpl_mix(it->first.dev, it->first.pipe)); ++it; }
            }
            uint32_t new_sz = (uint32_t)m->size();
            if (new_sz != old_sz) {
                __atomic_store_n(&sh.bloom, b, __ATOMIC_RELEASE);
                __atomic_store_n(&sh.count, new_sz, __ATOMIC_RELEASE);
                __atomic_fetch_sub(&vk32_gpl_count, old_sz - new_sz, __ATOMIC_RELEASE);
            }
        }
        pthread_rwlock_unlock(&sh.lock);
    }
}

/* Track secondary VkCommandBuffers so vkBeginCommandBuffer only converts pInheritanceInfo for
 * secondary buffers (Vulkan spec: pInheritanceInfo is ignored for primary buffers and may hold
 * uninitialized stack data; V32-7). Zero-lock fast path when no secondary buffers exist or Bloom misses. */
static constexpr uint32_t VK32_CB_SHARDS = 16u;
static inline uint64_t vk32_cb_mix(VkCommandBuffer cb)
{
    uint64_t h = (uint64_t)(uintptr_t)cb;
    h ^= h >> 33; h *= 0xff51afd7ed558ccdull; h ^= h >> 33;
    return h;
}
static inline uint32_t vk32_cb_shard_idx(uint64_t h) { return (uint32_t)(h & (VK32_CB_SHARDS - 1u)); }
static inline uint64_t vk32_cb_bloom_bits(uint64_t h) { return (1ull << ((h >> 4) & 63u)) | (1ull << ((h >> 10) & 63u)); }
struct vk32_sec_cb_val { VkDevice dev; VkCommandPool pool; };
using vk32_cb_table = std::unordered_map<VkCommandBuffer, vk32_sec_cb_val>;
struct alignas(64) vk32_cb_shard {
    pthread_rwlock_t lock = PTHREAD_RWLOCK_INITIALIZER;
    uint64_t bloom = 0;
    uint32_t count = 0;
    vk32_cb_table *tbl = nullptr;
};
static vk32_cb_shard vk32_sec_cb_shards[VK32_CB_SHARDS];
alignas(64) static uint32_t vk32_sec_cb_count;
static vk32_cb_table *vk32_sec_cb_map(vk32_cb_shard &sh, bool create)
{
    if (!sh.tbl && create) sh.tbl = new (std::nothrow) vk32_cb_table();
    return sh.tbl;
}
static void vk32_cb_record(VkDevice dev, const VkCommandBufferAllocateInfo *ai, const VkCommandBuffer *cbs)
{
    if (!ai || !cbs || ai->level != VK_COMMAND_BUFFER_LEVEL_SECONDARY || !ai->commandBufferCount) return;
    struct rec { VkCommandBuffer cb; uint64_t h; uint8_t shard; };
    NTSTATUS pst = 0;
    for (uint32_t off = 0; off < ai->commandBufferCount; off += 64u) {
        rec buf[64];
        uint32_t lim = ai->commandBufferCount - off < 64u ? ai->commandBufferCount - off : 64u, got = 0, shard_mask = 0;
        bool bad = false;
        for (uint32_t i = 0; i < lim; i++) {
            VkCommandBuffer cb = VK_NULL_HANDLE;
            if (!tt_probe_read_val(&cbs[off + i], &cb, &pst)) { bad = true; break; }
            if (cb != VK_NULL_HANDLE) {
                uint64_t h = vk32_cb_mix(cb);
                uint32_t s = vk32_cb_shard_idx(h);
                buf[got++] = { cb, h, (uint8_t)s };
                shard_mask |= 1u << s;
            }
        }
        for (uint32_t sm = shard_mask; sm; sm &= sm - 1u) {
            uint32_t s = (uint32_t)__builtin_ctz(sm);
            vk32_cb_shard &sh = vk32_sec_cb_shards[s];
            pthread_rwlock_wrlock(&sh.lock);
            auto *m = vk32_sec_cb_map(sh, true);
            if (m) {
                uint32_t old_sz = (uint32_t)m->size();
                uint64_t b = __atomic_load_n(&sh.bloom, __ATOMIC_RELAXED);
                for (uint32_t i = 0; i < got; i++) {
                    if (buf[i].shard != s) continue;
                    (*m)[buf[i].cb] = { dev, ai->commandPool };
                    b |= vk32_cb_bloom_bits(buf[i].h);
                }
                uint32_t new_sz = (uint32_t)m->size();
                __atomic_store_n(&sh.bloom, b, __ATOMIC_RELEASE);
                __atomic_store_n(&sh.count, new_sz, __ATOMIC_RELEASE);
                if (new_sz > old_sz) __atomic_fetch_add(&vk32_sec_cb_count, new_sz - old_sz, __ATOMIC_RELEASE);
            }
            pthread_rwlock_unlock(&sh.lock);
        }
        if (bad) break;
    }
}
static void vk32_cb_forget(uint32_t count, const VkCommandBuffer *cbs)
{
    if (!count || !cbs || !__atomic_load_n(&vk32_sec_cb_count, __ATOMIC_ACQUIRE)) return;
    struct rec { VkCommandBuffer cb; uint8_t shard; };
    NTSTATUS pst = 0;
    for (uint32_t off = 0; off < count; off += 64u) {
        rec buf[64];
        uint32_t lim = count - off < 64u ? count - off : 64u, got = 0, shard_mask = 0;
        bool bad = false;
        for (uint32_t i = 0; i < lim; i++) {
            VkCommandBuffer cb = VK_NULL_HANDLE;
            if (!tt_probe_read_val(&cbs[off + i], &cb, &pst)) { bad = true; break; }
            if (cb == VK_NULL_HANDLE) continue;
            uint64_t h = vk32_cb_mix(cb);
            uint32_t s = vk32_cb_shard_idx(h);
            vk32_cb_shard &sh = vk32_sec_cb_shards[s];
            if (!__atomic_load_n(&sh.count, __ATOMIC_ACQUIRE)) continue;
            uint64_t bits = vk32_cb_bloom_bits(h);
            if ((__atomic_load_n(&sh.bloom, __ATOMIC_ACQUIRE) & bits) != bits) continue;
            buf[got++] = { cb, (uint8_t)s };
            shard_mask |= 1u << s;
        }
        for (uint32_t sm = shard_mask; sm; sm &= sm - 1u) {
            uint32_t s = (uint32_t)__builtin_ctz(sm);
            vk32_cb_shard &sh = vk32_sec_cb_shards[s];
            pthread_rwlock_wrlock(&sh.lock);
            auto *m = vk32_sec_cb_map(sh, false);
            if (m) {
                uint32_t old_sz = (uint32_t)m->size();
                for (uint32_t i = 0; i < got; i++) {
                    if (buf[i].shard == s) m->erase(buf[i].cb);
                }
                uint32_t new_sz = (uint32_t)m->size();
                if (new_sz != old_sz) {
                    if (!new_sz) __atomic_store_n(&sh.bloom, 0ull, __ATOMIC_RELEASE);
                    __atomic_store_n(&sh.count, new_sz, __ATOMIC_RELEASE);
                    __atomic_fetch_sub(&vk32_sec_cb_count, old_sz - new_sz, __ATOMIC_RELEASE);
                }
            }
            pthread_rwlock_unlock(&sh.lock);
        }
        if (bad || !__atomic_load_n(&vk32_sec_cb_count, __ATOMIC_ACQUIRE)) break;
    }
}
static void vk32_cb_forget_owner(VkDevice dev, VkCommandPool pool, bool match_pool)
{
    if (!dev || (match_pool && !pool) || !__atomic_load_n(&vk32_sec_cb_count, __ATOMIC_ACQUIRE)) return;
    for (uint32_t s = 0; s < VK32_CB_SHARDS; s++) {
        vk32_cb_shard &sh = vk32_sec_cb_shards[s];
        if (!__atomic_load_n(&sh.count, __ATOMIC_ACQUIRE)) continue;
        pthread_rwlock_wrlock(&sh.lock);
        auto *m = vk32_sec_cb_map(sh, false);
        if (m) {
            uint32_t old_sz = (uint32_t)m->size();
            uint64_t b = 0;
            for (auto it = m->begin(); it != m->end(); ) {
                if (it->second.dev == dev && (!match_pool || it->second.pool == pool)) it = m->erase(it);
                else { b |= vk32_cb_bloom_bits(vk32_cb_mix(it->first)); ++it; }
            }
            uint32_t new_sz = (uint32_t)m->size();
            if (new_sz != old_sz) {
                __atomic_store_n(&sh.bloom, b, __ATOMIC_RELEASE);
                __atomic_store_n(&sh.count, new_sz, __ATOMIC_RELEASE);
                __atomic_fetch_sub(&vk32_sec_cb_count, old_sz - new_sz, __ATOMIC_RELEASE);
            }
        }
        pthread_rwlock_unlock(&sh.lock);
    }
}
static void vk32_cb_forget_pool(VkDevice dev, VkCommandPool pool) { vk32_cb_forget_owner(dev, pool, true); }
static void vk32_cb_forget_device(VkDevice dev) { vk32_cb_forget_owner(dev, VK_NULL_HANDLE, false); }
static bool vk32_cb_is_secondary(VkCommandBuffer cb)
{
    if (!cb || !__atomic_load_n(&vk32_sec_cb_count, __ATOMIC_ACQUIRE)) return false;
    uint64_t h = vk32_cb_mix(cb);
    vk32_cb_shard &sh = vk32_sec_cb_shards[vk32_cb_shard_idx(h)];
    if (!__atomic_load_n(&sh.count, __ATOMIC_ACQUIRE)) return false;
    uint64_t bits = vk32_cb_bloom_bits(h);
    if ((__atomic_load_n(&sh.bloom, __ATOMIC_ACQUIRE) & bits) != bits) return false;
    pthread_rwlock_rdlock(&sh.lock);
    auto *m = vk32_sec_cb_map(sh, false);
    bool r = m && m->find(cb) != m->end();
    pthread_rwlock_unlock(&sh.lock);
    return r;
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
            (s == VK32_S_VkGraphicsPipelineCreateInfo && !(gfx_mask >> m->woff / 4 & 1))) vk32_clear(to, m->n);
        else if (!vk32_peek_copy(to, from, m->n)) { a->oom = true; return; }
        break;
    case VK32_INLINE: {
        const vk32_struct *e = &vk32_structs[m->aux];
        for (int k = 0; k < m->n && !a->oom; k++) vk32_conv_in(a, m->aux, from + k * e->wsize, to + k * e->hsize, depth + 1, true);
        break;
    }
    case VK32_PTR:
    case VK32_OUTPTR: {
        bool active = true;
        if (s == VK32_S_VkWriteDescriptorSet) active = vk32_write_desc_ptr_active(h, m->woff);
        if (s == VK32_S_VkGraphicsPipelineCreateInfo) active = gfx_mask >> m->woff / 4 & 1;
        if (active) {
            if (m->count_hoff >= 0) memcpy(&cnt, h + m->count_hoff, sizeof cnt);
            if (!tt_peek_ptr(from, &wptr)) { a->oom = true; return; }
            hptr = vk32_in_d(a, m->aux, wptr, cnt, depth + 1);
        }
        memcpy(to, &hptr, sizeof hptr);
        break;
    }
    case VK32_PPTR: {
        void *pp_raw = NULL;
        if (!tt_peek_ptr(from, &pp_raw)) { a->oom = true; return; }
        void *const *pp = (void *const *)pp_raw;
        if (m->count_hoff >= 0) memcpy(&cnt, h + m->count_hoff, sizeof cnt);
        void **hp = NULL;
        if (pp && cnt) {
            size_t bytes = 0;
            NTSTATUS pst = 0;
            if (!__builtin_mul_overflow((size_t)cnt, sizeof(void *), &bytes) &&
                tt_probe_read_range(pp, bytes, &pst))
                hp = (void **)vk32_alloc(a, bytes);
            else a->oom = true;
            if (hp) for (uint32_t k = 0; k < cnt && !a->oom; k++) {
                void *elem = NULL;
                if (!tt_peek_ptr(&pp[k], &elem)) { a->oom = true; break; }
                hp[k] = vk32_in_d(a, m->aux, elem, 1, depth + 1);
            }
        }
        memcpy(to, &hp, sizeof hp);
        break;
    }
    case VK32_PNEXT:
        if (walk_pnext && !tt_peek_ptr(from, &wptr)) { a->oom = true; return; }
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
            case VK32_COPY: if (!vk32_peek_copy(to, from, arm->n)) { a->oom = true; return; } break;
            case VK32_INLINE: vk32_conv_in(a, arm->aux, from, to, depth + 1, true); break;
            case VK32_PTR:
            case VK32_OUTPTR:
                if (!tt_peek_ptr(from, &wptr)) { a->oom = true; return; }
                hptr = vk32_in_d(a, arm->aux, wptr, 1, depth + 1);
                memcpy(to, &hptr, sizeof hptr);
                break;
            }
            break;
        }
        break;
    }
    case VK32_THUNK: if (!vk32_peek_copy(to, from, 4)) { a->oom = true; return; } break;   /* the thunk converts it; the way back leaves it like every pointer */
    case VK32_BYTES: if (!vk32_peek_bytes(to, from, m->n)) { a->oom = true; return; } break;
    case VK32_ZERO: vk32_copy_bytes(to, NULL, m->n); break;
    }
}
/* A plain array something is decided by: the driver gets the copy that was looked at. */
template <typename T>
static void vk32_own_array(vk32_arena *a, const T **array, uint32_t n)
{
    if (!*array || !n) return;
    size_t bytes = 0;
    NTSTATUS pst = 0;
    if (__builtin_mul_overflow((size_t)n, sizeof(T), &bytes) || bytes > (size_t)INT32_MAX ||
        !tt_probe_read_range(*array, bytes, &pst)) { a->oom = true; return; }
    T *own = (T *)vk32_alloc(a, bytes);
    if (!own || !vk32_peek_copy((char *)own, (const char *)*array, (int)bytes)) { a->oom = true; return; }
    *array = own;
}
/* Which state pointers of a graphics pipeline count depends on its flags, its chain, its stages and other states; the others may
 * be uninitialised. What decides is converted first and looked at in the copy: the program's memory is read once.
 * The members up to pDynamicState have 4 bytes and the same offset on both sides. */
static void vk32_gfx_pipe_in(vk32_arena *a, const char *w, char *h, int depth)
{
#define BIT(member) (1u << offsetof(VkGraphicsPipelineCreateInfo, member) / 4)
    constexpr int S = VK32_S_VkGraphicsPipelineCreateInfo;
    constexpr uint32_t second = BIT(stageCount) | BIT(pStages) | BIT(pRasterizationState) | BIT(pDynamicState),
        third = BIT(pVertexInputState) | BIT(pInputAssemblyState) | BIT(pTessellationState) | BIT(pViewportState) | BIT(pMultisampleState) |
                BIT(pDepthStencilState) | BIT(pColorBlendState);
    auto convert = [&](uint32_t which, uint32_t active) {
        for (int i = 0; i < vk32_structs[S].nm && !a->oom; i++) {
            const vk32_member *m = &vk32_members[vk32_structs[S].first + i];
            if (which >> m->woff / 4 & 1) vk32_in_step(a, S, m, w, h, depth, true, active);
        }
        return !a->oom;
    };
    const VkGraphicsPipelineCreateInfo *c = (const VkGraphicsPipelineCreateInfo *)h;
    if (!convert(~(second | third), ~0u)) return;
    for (vk32_base *p = (vk32_base *)c->pNext; p; p = (vk32_base *)p->pNext)
        if (p->sType == VK_STRUCTURE_TYPE_PIPELINE_LIBRARY_CREATE_INFO_KHR)
            vk32_own_array(a, &((VkPipelineLibraryCreateInfoKHR *)p)->pLibraries, ((VkPipelineLibraryCreateInfoKHR *)p)->libraryCount);
    if (a->oom) return;
    vk32_gpl_info i = vk32_gpl_parse_info(vk32_cur_dev, c);
    bool has_vi = i.direct & VK_GRAPHICS_PIPELINE_LIBRARY_VERTEX_INPUT_INTERFACE_BIT_EXT;
    bool has_prerast = i.direct & VK_GRAPHICS_PIPELINE_LIBRARY_PRE_RASTERIZATION_SHADERS_BIT_EXT;
    bool has_frag = i.direct & VK_GRAPHICS_PIPELINE_LIBRARY_FRAGMENT_SHADER_BIT_EXT;
    bool has_fo = i.direct & VK_GRAPHICS_PIPELINE_LIBRARY_FRAGMENT_OUTPUT_INTERFACE_BIT_EXT;

    if (!convert(second, BIT(pDynamicState) /* always NULL or valid */ | (has_prerast || has_frag ? BIT(stageCount) | BIT(pStages) : 0) |
                 (has_prerast ? BIT(pRasterizationState) : 0))) return;
    VkShaderStageFlags stages = 0;
    if (c->pStages) for (uint32_t k = 0; k < c->stageCount; k++) stages |= (VkShaderStageFlags)c->pStages[k].stage;
    bool dyn_discard = false, dyn_vertex_input = false;
    if (VkPipelineDynamicStateCreateInfo *dyn = (VkPipelineDynamicStateCreateInfo *)c->pDynamicState) {
        vk32_own_array(a, &dyn->pDynamicStates, dyn->dynamicStateCount);
        if (a->oom) return;
        if (dyn->pDynamicStates) for (uint32_t k = 0; k < dyn->dynamicStateCount; k++) {
            if (dyn->pDynamicStates[k] == VK_DYNAMIC_STATE_RASTERIZER_DISCARD_ENABLE) dyn_discard = true;
            else if (dyn->pDynamicStates[k] == VK_DYNAMIC_STATE_VERTEX_INPUT_EXT) dyn_vertex_input = true;
        }
    }
    bool mesh = stages & (VK_SHADER_STAGE_MESH_BIT_EXT | VK_SHADER_STAGE_MESH_BIT_NV);
    bool tess = stages & (VK_SHADER_STAGE_TESSELLATION_CONTROL_BIT | VK_SHADER_STAGE_TESSELLATION_EVALUATION_BIT);
    bool shown = !(c->pRasterizationState && !dyn_discard && c->pRasterizationState->rasterizerDiscardEnable);
    bool any_format = c->renderPass != VK_NULL_HANDLE || !i.rendering;

    convert(third, (has_vi && !mesh && !dyn_vertex_input ? BIT(pVertexInputState) : 0) | (has_vi && !mesh ? BIT(pInputAssemblyState) : 0) |
                   (has_prerast && tess ? BIT(pTessellationState) : 0) | (has_prerast && shown ? BIT(pViewportState) : 0) |
                   ((has_frag || has_fo) && shown ? BIT(pMultisampleState) : 0) |
                   (has_frag && shown && (any_format || i.depth) ? BIT(pDepthStencilState) : 0) |
                   (has_fo && shown && (any_format || i.color) ? BIT(pColorBlendState) : 0));
#undef BIT
}
static void vk32_conv_in(vk32_arena *a, int s, const char *w, char *h, int depth, bool walk_pnext)
{
    const vk32_struct *st = &vk32_structs[s];
    if (depth >= 64) { a->oom = true; vk32_clear(h, (int)st->hsize); return; }
    if (s == VK32_S_VkGraphicsPipelineCreateInfo) { vk32_gfx_pipe_in(a, w, h, depth); return; }
    for (int i = 0; i < st->nm && !a->oom; i++) vk32_in_step(a, s, &vk32_members[st->first + i], w, h, depth, walk_pnext, ~0u);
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
    if (depth >= 64) { a->oom = true; return NULL; }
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
static inline uint32_t vk32_read_out_u32(vk32_arena *a, uint32_t *p)
{
    if (!p) return 0;
    NTSTATUS pst = 0;
    uint32_t v = 0;
    if (!tt_probe_write_range(p, sizeof *p, &pst) || !tt_peek_copy(&v, p, sizeof v)) {
        a->oom = true;
        return 0;
    }
    return v;
}
static void *vk32_in(vk32_arena *a, int s, const void *win, uint32_t count)
{
    return vk32_in_d(a, s, win, count, 0);
}
static void *vk32_in_out(vk32_arena *a, int s, void *win, uint32_t count)
{
    if (!win || !count) return win;
    const vk32_struct *st = &vk32_structs[s];
    size_t wbytes = 0;
    NTSTATUS pst = 0;
    if (__builtin_mul_overflow((size_t)st->wsize, (size_t)count, &wbytes) ||
        !tt_probe_write_range(win, wbytes, &pst)) {
        a->oom = true;
        return NULL;
    }
    return vk32_in_d(a, s, win, count, 0);
}
static bool vk32_out_d(int s, void *win, const void *host, uint32_t count, int depth);
static bool vk32_conv_out(int s, char *w, const char *h, int depth = 0, bool walk_pnext = true)
{
    if (depth >= 64) return true;
    const vk32_struct *st = &vk32_structs[s];
    /* convert non-const struct array pointers before VK32_COPY overwrites caller capacity counts */
    for (int i = 0; i < st->nm; i++) {
        const vk32_member *m = &vk32_members[st->first + i];
        if (m->kind != VK32_OUTPTR) continue;
        void *wp = NULL;
        const void *hp = NULL;
        if (!tt_peek_ptr(w + m->woff, &wp)) return false;
        memcpy(&hp, h + m->hoff, sizeof hp);
        if (!wp || !hp) continue;
        uint32_t cnt = 1;
        if (m->count_woff >= 0 && m->count_hoff >= 0) {
            uint32_t wcap = 0, hcnt = 0;
            if (!tt_peek_u32(w + m->count_woff, &wcap)) return false;
            memcpy(&hcnt, h + m->count_hoff, sizeof hcnt);
            cnt = hcnt < wcap ? hcnt : wcap;
        }
        if (cnt && !vk32_out_d(m->aux, wp, hp, cnt, depth + 1)) return false;
    }
    for (int i = 0; i < st->nm; i++) {
        const vk32_member *m = &vk32_members[st->first + i];
        switch (m->kind) {
        case VK32_COPY:
            if (!vk32_poke_copy(w + m->woff, h + m->hoff, m->n)) return false;
            break;
        case VK32_BYTES:
            if (!vk32_poke_bytes(w + m->woff, h + m->hoff, m->n)) return false;
            break;
        case VK32_INLINE: {
            const vk32_struct *e = &vk32_structs[m->aux];
            for (int k = 0; k < m->n; k++)
                if (!vk32_conv_out(m->aux, w + m->woff + k * e->wsize, h + m->hoff + k * e->hsize, depth + 1, true)) return false;
            break;
        }
        case VK32_PNEXT: {   /* pair the chains by sType iteratively with Floyd cycle guard; nodes the host never saw are skipped */
            if (!walk_pnext) break;
            void *wn_raw = NULL;
            const vk32_base *hn = NULL;
            if (!tt_peek_ptr(w + m->woff, &wn_raw)) return false;
            vk32_base *wn = (vk32_base *)wn_raw;
            vk32_base *wslow = wn;
            bool wadv = false;
            memcpy(&hn, h + m->hoff, sizeof hn);
            NTSTATUS pst = 0;
            auto wn_step = [&](void *wnext) -> bool {
                wn = (vk32_base *)wnext;
                if (wn && wn == wslow) return false;
                if (wadv && wslow) {
                    void *snext = NULL;
                    if (!tt_peek_ptr(&wslow->pNext, &snext)) return false;
                    wslow = (vk32_base *)snext;
                    if (wn && wn == wslow) return false;
                }
                wadv = !wadv;
                return true;
            };
            while (wn && hn) {
                uint32_t wstype = 0;
                void *wnext = NULL;
                while (wn) {
                    if (!tt_peek_u32(&wn->sType, &wstype) || !tt_peek_ptr(&wn->pNext, &wnext)) return false;
                    if ((VkStructureType)wstype == hn->sType) break;
                    if (!wn_step(wnext)) return false;
                }
                if (!wn) break;
                int t = vk32_lookup(hn->sType, NULL);
                if (t >= 0 && tt_probe_write_range(wn, vk32_structs[t].wsize, &pst))
                    if (!vk32_conv_out(t, (char *)wn, (const char *)hn, depth + 1, false)) return false;
                if (!wn_step(wnext)) return false;
                hn = (const vk32_base *)hn->pNext;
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
                case VK32_COPY:
                    if (!vk32_poke_copy(w + m->woff, h + m->hoff, arm->n)) return false;
                    break;
                case VK32_INLINE:
                    if (!vk32_conv_out(arm->aux, w + m->woff, h + m->hoff, depth + 1, true)) return false;
                    break;
                case VK32_OUTPTR: {
                    void *wp = NULL;
                    const void *hp = NULL;
                    if (!tt_peek_ptr(w + m->woff, &wp)) return false;
                    memcpy(&hp, h + m->hoff, sizeof hp);
                    if (wp && hp && !vk32_out_d(arm->aux, wp, hp, 1, depth + 1)) return false;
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
    return true;
}
static bool vk32_out_d(int s, void *win, const void *host, uint32_t count, int depth)
{
    if (!win || !host || win == host || depth >= 64) return true;
    const vk32_struct *st = &vk32_structs[s];
    size_t wbytes = 0;
    NTSTATUS pst = 0;
    if (__builtin_mul_overflow((size_t)st->wsize, (size_t)count, &wbytes) ||
        !tt_probe_write_range(win, wbytes, &pst))
        return false;
    for (uint32_t i = 0; i < count; i++)
        if (!vk32_conv_out(s, (char *)win + i * st->wsize, (const char *)host + i * st->hsize, depth, true)) return false;
    return true;
}
static void vk32_out(int s, void *win, const void *host, uint32_t count)
{
    (void)vk32_out_d(s, win, host, count, 0);
}
static void vk32_conv_to_win(vk32_arena *a, int s, char *w, const char *h, int depth = 0, bool walk_pnext = true);
static void *vk32_to_win_d(vk32_arena *a, int s, const void *host, uint32_t count, int depth);
static void *vk32_chain_to_win(vk32_arena *a, const void *h, int depth = 0)
{
    if (depth >= 64) { a->oom = true; return NULL; }
    void *head = NULL;
    void **tail = &head;
    const vk32_base *n = (const vk32_base *)h;
    const vk32_base *slow = n;
    bool advance_slow = false;
    while (n) {
        int s = vk32_lookup(n->sType, a);
        if (s >= 0) {
            char *w = (char *)vk32_alloc(a, vk32_structs[s].wsize);
            if (!w) return head;
            vk32_conv_to_win(a, s, w, (const char *)n, depth + 1, false);
            *(void **)(w + 4) = NULL;
            *tail = w;
            tail = (void **)(w + 4);
        }
        n = (const vk32_base *)n->pNext;
        if (n && n == slow) { a->oom = true; return head; }
        if (advance_slow && slow) {
            slow = (const vk32_base *)slow->pNext;
            if (n && n == slow) { a->oom = true; return head; }
        }
        advance_slow = !advance_slow;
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
    if (depth >= 64) { a->oom = true; return NULL; }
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

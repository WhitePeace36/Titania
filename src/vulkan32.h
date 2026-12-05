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
enum { VK32_COPY = 1, VK32_INLINE, VK32_PTR, VK32_OUTPTR, VK32_PPTR, VK32_PNEXT };
typedef struct { int kind, woff, hoff, n, count_woff, count_hoff, aux; } vk32_member;
typedef struct { const char *name; unsigned wsize, hsize; VkStructureType stype; int first, nm; } vk32_struct;
typedef struct vk32_chunk { struct vk32_chunk *next; } vk32_chunk;
typedef struct { char *cur, *end; vk32_chunk *chunks; char buf[1024] __attribute__((aligned(16))); } vk32_arena;
static inline void vk32_arena_init(vk32_arena *a) { a->cur = a->buf; a->end = a->buf + sizeof a->buf; a->chunks = NULL; }
static void vk32_arena_free(vk32_arena *a);
static void *vk32_in(vk32_arena *a, int s, const void *win, uint32_t count);
static void vk32_out(int s, void *win, const void *host, uint32_t count);
static void *vk32_to_win(vk32_arena *a, int s, const void *host, uint32_t count);
#endif

#if defined(VK32_IMPLEMENTATION) && !defined(__x86_64__)
static void *vk32_alloc(vk32_arena *a, size_t n)
{
    n = (n + 15) & ~(size_t)15;
    if ((size_t)(a->end - a->cur) < n) {
        size_t sz = n > 16384 ? n : 16384;
        vk32_chunk *c = (vk32_chunk *)malloc(sizeof(vk32_chunk) + 16 + sz);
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
/* sType -> struct index: sorted on first use */
typedef struct { int stype, s; } vk32_stype_ent;
static vk32_stype_ent *vk32_stypes;
static int vk32_nstypes;
static int vk32_cmp(const void *x, const void *y) { int a = ((const vk32_stype_ent *)x)->stype, b = ((const vk32_stype_ent *)y)->stype; return a < b ? -1 : a > b; }
static int vk32_lookup(VkStructureType t)
{
    vk32_stype_ent *tab = __atomic_load_n(&vk32_stypes, __ATOMIC_ACQUIRE);
    if (!tab) {
        vk32_stype_ent *nt = (vk32_stype_ent *)malloc(sizeof *nt * VK32_NSTRUCTS);
        int n = 0;
        for (int i = 0; i < VK32_NSTRUCTS; i++) if ((int)vk32_structs[i].stype != -1) nt[n++] = { (int)vk32_structs[i].stype, i };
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

static void vk32_conv_in(vk32_arena *a, int s, const char *w, char *h);
static void *vk32_chain_in(vk32_arena *a, const void *w)
{
    for (const vk32_base *n = (const vk32_base *)w; n; n = (const vk32_base *)n->pNext) {
        int s = vk32_lookup(n->sType);
        if (s < 0) continue;   /* newer than our headers: the host could not use it either */
        char *h = (char *)vk32_alloc(a, vk32_structs[s].hsize);
        vk32_conv_in(a, s, (const char *)n, h);   /* converts the rest of the chain through its pNext */
        return h;
    }
    return NULL;
}
/* Spec-ignored pointer guards for structs whose pointers are only valid under specific enum/stage/state discriminants
 * (calling code is allowed by the Vulkan spec to leave inactive pointers uninitialized). */
static bool vk32_write_desc_ptr_active(const char *w, int woff)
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

static uint32_t vk32_gfx_pipe_active_mask(const char *w)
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

    VkPipelineCreateFlags flags = 0;
    uint32_t stage_count = 0;
    const char *stages_ptr = NULL;
    const VkPipelineRasterizationStateCreateInfo *rast = NULL;
    const VkPipelineDynamicStateCreateInfo *dyn = NULL;
    VkRenderPass render_pass = VK_NULL_HANDLE;
    const vk32_base *pnext = NULL;
    memcpy(&pnext, w + 4, sizeof pnext);
    memcpy(&flags, w + 8, sizeof flags);
    memcpy(&stage_count, w + 12, sizeof stage_count);
    memcpy(&stages_ptr, w + 16, sizeof stages_ptr);
    memcpy(&rast, w + 36, sizeof rast);
    memcpy(&dyn, w + 52, sizeof dyn);
    memcpy(&render_pass, w + 64, sizeof render_pass);

    bool has_vi = true, has_prerast = true, has_frag = true, has_fo = true;
    bool dyn_rend_found = false, dyn_rend_has_ds = true, dyn_rend_has_color = true;
    int lim = 0;
    for (const vk32_base *p = pnext; p && lim < 256; p = (const vk32_base *)p->pNext, lim++) {
        if (p->sType == VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_LIBRARY_CREATE_INFO_EXT &&
            (flags & VK_PIPELINE_CREATE_LIBRARY_BIT_KHR)) {
            const VkGraphicsPipelineLibraryCreateInfoEXT *lib = (const VkGraphicsPipelineLibraryCreateInfoEXT *)p;
            has_vi = (lib->flags & VK_GRAPHICS_PIPELINE_LIBRARY_VERTEX_INPUT_INTERFACE_BIT_EXT) != 0;
            has_prerast = (lib->flags & VK_GRAPHICS_PIPELINE_LIBRARY_PRE_RASTERIZATION_SHADERS_BIT_EXT) != 0;
            has_frag = (lib->flags & VK_GRAPHICS_PIPELINE_LIBRARY_FRAGMENT_SHADER_BIT_EXT) != 0;
            has_fo = (lib->flags & VK_GRAPHICS_PIPELINE_LIBRARY_FRAGMENT_OUTPUT_INTERFACE_BIT_EXT) != 0;
        } else if (p->sType == VK_STRUCTURE_TYPE_PIPELINE_RENDERING_CREATE_INFO) {
            const VkPipelineRenderingCreateInfo *rc = (const VkPipelineRenderingCreateInfo *)p;
            dyn_rend_found = true;
            dyn_rend_has_ds = rc->depthAttachmentFormat != VK_FORMAT_UNDEFINED || rc->stencilAttachmentFormat != VK_FORMAT_UNDEFINED;
            dyn_rend_has_color = rc->colorAttachmentCount > 0;
        }
    }

    VkShaderStageFlags stage_bits = 0;
    if (stages_ptr && stage_count) {
        unsigned stride = vk32_structs[VK32_S_VkPipelineShaderStageCreateInfo].wsize;
        for (uint32_t k = 0; k < stage_count; k++) {
            VkShaderStageFlagBits st_bit = (VkShaderStageFlagBits)0;
            memcpy(&st_bit, stages_ptr + (size_t)k * stride + 12, sizeof st_bit);
            stage_bits |= (VkShaderStageFlags)st_bit;
        }
    }
    bool dyn_raster_discard = false, dyn_vertex_input = false;
    if (dyn && dyn->dynamicStateCount && dyn->pDynamicStates) {
        for (uint32_t k = 0; k < dyn->dynamicStateCount; k++) {
            if (dyn->pDynamicStates[k] == VK_DYNAMIC_STATE_RASTERIZER_DISCARD_ENABLE) dyn_raster_discard = true;
            else if (dyn->pDynamicStates[k] == VK_DYNAMIC_STATE_VERTEX_INPUT_EXT) dyn_vertex_input = true;
        }
    }
    bool has_mesh = (stage_bits & (VK_SHADER_STAGE_MESH_BIT_EXT | VK_SHADER_STAGE_MESH_BIT_NV)) != 0;
    bool has_tess = (stage_bits & (VK_SHADER_STAGE_TESSELLATION_CONTROL_BIT | VK_SHADER_STAGE_TESSELLATION_EVALUATION_BIT)) != 0;
    bool rast_discard_static = has_prerast && rast && rast->rasterizerDiscardEnable && !dyn_raster_discard;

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
    mask |= 1u << 8;                                                /* pDynamicState (52) */
    return mask;
}

static void vk32_conv_in(vk32_arena *a, int s, const char *w, char *h)
{
    const vk32_struct *st = &vk32_structs[s];
    memset(h, 0, st->hsize);
    uint32_t gfx_mask = s == VK32_S_VkGraphicsPipelineCreateInfo ? vk32_gfx_pipe_active_mask(w) : ~0u;
    for (int i = 0; i < st->nm; i++) {
        const vk32_member *m = &vk32_members[st->first + i];
        switch (m->kind) {
        case VK32_COPY:
            if (s == VK32_S_VkWriteDescriptorSet && !vk32_write_desc_ptr_active(w, m->woff)) break;
            memcpy(h + m->hoff, w + m->woff, (size_t)m->n);
            break;
        case VK32_INLINE: {
            const vk32_struct *e = &vk32_structs[m->aux];
            for (int k = 0; k < m->n; k++) vk32_conv_in(a, m->aux, w + m->woff + k * e->wsize, h + m->hoff + k * e->hsize);
            break;
        }
        case VK32_PTR:
        case VK32_OUTPTR: {
            if (s == VK32_S_VkWriteDescriptorSet && !vk32_write_desc_ptr_active(w, m->woff)) break;
            if (s == VK32_S_VkGraphicsPipelineCreateInfo && m->woff >= 20 && m->woff <= 52) {
                unsigned bit = (unsigned)((m->woff - 20) / 4);
                if (!(gfx_mask & (1u << bit))) break;
            }
            uint32_t cnt = m->count_woff >= 0 ? *(const uint32_t *)(w + m->count_woff) : 1;
            *(void **)(h + m->hoff) = vk32_in(a, m->aux, *(void *const *)(w + m->woff), cnt);
            break;
        }
        case VK32_PPTR: {
            void *const *pp = *(void *const *const *)(w + m->woff);
            uint32_t cnt = m->count_woff >= 0 ? *(const uint32_t *)(w + m->count_woff) : 1;
            void **hp = NULL;
            if (pp && cnt) {
                hp = (void **)vk32_alloc(a, cnt * sizeof(void *));
                for (uint32_t k = 0; k < cnt; k++) hp[k] = vk32_in(a, m->aux, pp[k], 1);
            }
            *(void **)(h + m->hoff) = pp ? (void *)hp : NULL;
            break;
        }
        case VK32_PNEXT: *(void **)(h + m->hoff) = vk32_chain_in(a, *(void *const *)(w + m->woff)); break;
        }
    }
}
static void *vk32_in(vk32_arena *a, int s, const void *win, uint32_t count)
{
    if (!win || !count) return (void *)win;
    const vk32_struct *st = &vk32_structs[s];
    char *h = (char *)vk32_alloc(a, (size_t)st->hsize * count);
    for (uint32_t i = 0; i < count; i++) vk32_conv_in(a, s, (const char *)win + i * st->wsize, h + i * st->hsize);
    return h;
}
static void vk32_conv_out(int s, char *w, const char *h)
{
    const vk32_struct *st = &vk32_structs[s];
    /* convert non-const struct array pointers before VK32_COPY overwrites caller capacity counts */
    for (int i = 0; i < st->nm; i++) {
        const vk32_member *m = &vk32_members[st->first + i];
        if (m->kind != VK32_OUTPTR) continue;
        void *wp = *(void **)(w + m->woff);
        const void *hp = *(const void *const *)(h + m->hoff);
        if (!wp || !hp) continue;
        uint32_t cnt = 1;
        if (m->count_woff >= 0 && m->count_hoff >= 0) {
            uint32_t wcap = *(const uint32_t *)(w + m->count_woff);
            uint32_t hcnt = *(const uint32_t *)(h + m->count_hoff);
            cnt = hcnt < wcap ? hcnt : wcap;
        }
        if (cnt) vk32_out(m->aux, wp, hp, cnt);
    }
    for (int i = 0; i < st->nm; i++) {
        const vk32_member *m = &vk32_members[st->first + i];
        switch (m->kind) {
        case VK32_COPY: memcpy(w + m->woff, h + m->hoff, (size_t)m->n); break;
        case VK32_INLINE: {
            const vk32_struct *e = &vk32_structs[m->aux];
            for (int k = 0; k < m->n; k++) vk32_conv_out(m->aux, w + m->woff + k * e->wsize, h + m->hoff + k * e->hsize);
            break;
        }
        case VK32_PNEXT: {   /* pair the chains by sType; nodes the host never saw are skipped */
            vk32_base *wn = *(vk32_base **)(w + m->woff);
            const vk32_base *hn = *(const vk32_base *const *)(h + m->hoff);
            while (wn && hn && wn->sType != hn->sType) wn = (vk32_base *)wn->pNext;
            if (wn && hn) { int t = vk32_lookup(hn->sType); if (t >= 0) vk32_conv_out(t, (char *)wn, (const char *)hn); }
            break;
        }
        default: break;   /* pointers the caller passed stay */
        }
    }
}
static void vk32_out(int s, void *win, const void *host, uint32_t count)
{
    if (!win || !host || win == host) return;
    const vk32_struct *st = &vk32_structs[s];
    for (uint32_t i = 0; i < count; i++) vk32_conv_out(s, (char *)win + i * st->wsize, (const char *)host + i * st->hsize);
}
static void vk32_conv_to_win(vk32_arena *a, int s, char *w, const char *h);
static void *vk32_chain_to_win(vk32_arena *a, const void *h)
{
    for (const vk32_base *n = (const vk32_base *)h; n; n = (const vk32_base *)n->pNext) {
        int s = vk32_lookup(n->sType);
        if (s < 0) continue;
        char *w = (char *)vk32_alloc(a, vk32_structs[s].wsize);
        vk32_conv_to_win(a, s, w, (const char *)n);
        return w;
    }
    return NULL;
}
static void vk32_conv_to_win(vk32_arena *a, int s, char *w, const char *h)
{
    const vk32_struct *st = &vk32_structs[s];
    memset(w, 0, st->wsize);
    for (int i = 0; i < st->nm; i++) {
        const vk32_member *m = &vk32_members[st->first + i];
        switch (m->kind) {
        case VK32_COPY: memcpy(w + m->woff, h + m->hoff, (size_t)m->n); break;
        case VK32_INLINE: {
            const vk32_struct *e = &vk32_structs[m->aux];
            for (int k = 0; k < m->n; k++) vk32_conv_to_win(a, m->aux, w + m->woff + k * e->wsize, h + m->hoff + k * e->hsize);
            break;
        }
        case VK32_PTR:
        case VK32_OUTPTR: {
            uint32_t cnt = m->count_hoff >= 0 ? *(const uint32_t *)(h + m->count_hoff) : 1;
            *(void **)(w + m->woff) = vk32_to_win(a, m->aux, *(void *const *)(h + m->hoff), cnt);
            break;
        }
        case VK32_PPTR: {
            void *const *pp = *(void *const *const *)(h + m->hoff);
            uint32_t cnt = m->count_hoff >= 0 ? *(const uint32_t *)(h + m->count_hoff) : 1;
            void **wp = NULL;
            if (pp && cnt) {
                wp = (void **)vk32_alloc(a, cnt * sizeof(void *));
                for (uint32_t k = 0; k < cnt; k++) wp[k] = vk32_to_win(a, m->aux, pp[k], 1);
            }
            *(void **)(w + m->woff) = pp ? (void *)wp : NULL;
            break;
        }
        case VK32_PNEXT: *(void **)(w + m->woff) = vk32_chain_to_win(a, *(void *const *)(h + m->hoff)); break;
        }
    }
}
static void *vk32_to_win(vk32_arena *a, int s, const void *host, uint32_t count)
{
    if (!host || !count) return (void *)host;
    const vk32_struct *st = &vk32_structs[s];
    char *w = (char *)vk32_alloc(a, (size_t)st->wsize * count);
    for (uint32_t i = 0; i < count; i++) vk32_conv_to_win(a, s, w + i * st->wsize, (const char *)host + i * st->hsize);
    return w;
}
#endif
